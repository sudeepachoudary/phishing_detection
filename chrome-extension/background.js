chrome.runtime.onInstalled.addListener(() => {
  updateBlacklist();
});

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'updateBlacklist') {
    updateBlacklist();
  }
});

async function updateBlacklist() {
  try {
    const response = await fetch('http://localhost:5000/api/blacklist');
    const data = await response.json();
    const blacklist = data.blacklist;

    // Create rules for blocking
    const rules = blacklist.map((url, index) => ({
      id: index + 1,
      priority: 1,
      action: {
        type: 'redirect',
        redirect: { extensionPath: '/blocked.html' }
      },
      condition: {
        urlFilter: url,
        resourceTypes: ['main_frame']
      }
    }));

    // Update rules
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: Array.from({ length: 1000 }, (_, i) => i + 1), // Remove old rules
      addRules: rules
    });

    console.log('Blacklist updated');
  } catch (error) {
    console.error('Error updating blacklist:', error);
  }
}
