document.addEventListener('DOMContentLoaded', async () => {
  const container = document.getElementById('logs');
  const statusEl = document.getElementById('ai-status');
  const aiConfig = { expectedOutputs: [{ type: "text", languages: ["en"] }] };

  try {
    const modelAPI = (chrome.aiOriginTrial && chrome.aiOriginTrial.languageModel) || LanguageModel;
    const status = await modelAPI?.availability(aiConfig);

    if (status === 'available' || status === 'readily') {
      statusEl.innerText = "GEMINI NANO: ACTIVE";
      statusEl.style.color = "#137333";
    } else {
      statusEl.innerText = `GEMINI NANO: ${status?.toUpperCase() || 'OFFLINE'}`;
    }
  } catch (err) {
    statusEl.innerText = "GEMINI NANO: ERROR";
  }

  const { blockedLogs = [] } = await chrome.storage.local.get('blockedLogs');
  if (blockedLogs.length === 0) {
    container.innerHTML = "No threats detected.";
  } else {
    container.innerHTML = blockedLogs.map(log => `
      <div class="log-item">
        <span class="date">${log.displayTime}</span>
        <span class="url-text">${log.url}</span>
        <span class="reason">${log.reason}</span>
      </div>
    `).join('');
  }
});