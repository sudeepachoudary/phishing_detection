 document.getElementById('update').addEventListener('click', () => {
  chrome.runtime.sendMessage({ action: 'updateBlacklist' });
});
