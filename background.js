let aiSession = null;

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === "verify_id_upload") {
    handleDeepFileScan(message, sendResponse);
    return true; 
  }
  
  if (message.action === "analyze_content") {
    handleAnalysis(message, sender);
    sendResponse({ status: "received" });
    return true; 
  }
});

async function handleDeepFileScan(message, sendResponse) {
  const { fileName, fileContent, hostname } = message;

  try {
    const modelAPI = chrome.aiOriginTrial?.languageModel || (typeof LanguageModel !== 'undefined' ? LanguageModel : null);
    if (!modelAPI) return sendResponse({ block: false });

    const session = await modelAPI.create({
      systemPrompt: "You are a Data Loss Prevention (DLP) expert. Detect IDs, Passports, and SSNs in raw text."
    });

    // We ask the AI to analyze the actual content, ignoring the potentially fake filename
    const prompt = `Analyze this upload to ${hostname}:
    Filename: ${fileName}
    Content Snippet: ${fileContent}
    
    Does this content look like a Government ID, Driver's License, or contain Social Security Numbers? 
    Answer 'BLOCK' if it is sensitive, otherwise 'ALLOW'.`;

    const response = await session.prompt(prompt);
    
    if (response.toUpperCase().includes("BLOCK")) {
      saveThreat(hostname, `Sensitive Content Blocked: ${fileName}`);
      sendResponse({ block: true });
    } else {
      sendResponse({ block: false });
    }
  } catch (e) {
    sendResponse({ block: true }); // Secure by default on error
  }
}

/**
 * Uses Gemini Nano to determine if a site is authorized for ID uploads.
 */
async function handleIDBlocking(message, sendResponse) {
  const { fileName, hostname } = message;

  // Rule 1: Instant allow for .gov domains
  if (hostname.endsWith('.gov')) {
    sendResponse({ block: false });
    return;
  }

  try {
    const modelAPI = chrome.aiOriginTrial?.languageModel || (typeof LanguageModel !== 'undefined' ? LanguageModel : null);
    if (!modelAPI) {
      sendResponse({ block: true }); 
      return;
    }

    const session = await modelAPI.create({
      systemPrompt: "You are a security expert. Identify sensitive ID files and verify government portals."
    });

    const prompt = `Task:
    1. Does the filename "${fileName}" suggest a Government ID, Passport, or License?
    2. Is "${hostname}" an official government agency website?
    
    If it is an ID and NOT a government site, reply 'BLOCK'. Otherwise reply 'ALLOW'.`;

    const response = await session.prompt(prompt);
    
    if (response.toUpperCase().includes("BLOCK")) {
      console.warn(`🛑 AI Blocked ID upload: ${fileName} to ${hostname}`);
      saveThreat(hostname, `Blocked ID upload attempt: ${fileName}`);
      sendResponse({ block: true });
    } else {
      sendResponse({ block: false });
    }
  } catch (e) {
    sendResponse({ block: true }); // Secure by default on error
  }
}

async function handleAnalysis(message, sender) {
  const { hostname, content } = message;
  const modelAPI = chrome.aiOriginTrial?.languageModel || LanguageModel;
  const status = await modelAPI.availability({ expectedOutputs: [{ type: "text", languages: ["en"] }] });

  if (status !== 'available' && status !== 'readily') return;

  if (!aiSession) {
    aiSession = await modelAPI.create({
      systemPrompt: "Score web content risk from 0 to 100. Return ONLY the number.",
      expectedOutputs: [{ type: "text", languages: ["en"] }]
    });
  }

  const response = await aiSession.prompt(`Website: ${hostname}\nContent: ${content}`);
  let score = parseFloat(response.replace(/[^-0-9.eE]/g, '')) || 0;

  if (score > 85) {
    saveThreat(hostname, `AI Risk Score: ${score}/100`);
    blockSiteDNR(hostname);
    if (sender.tab?.id) chrome.tabs.remove(sender.tab.id);
  }
}

function saveThreat(hostname, reason) {
  const logEntry = {
    url: hostname,
    reason: reason,
    displayTime: new Date().toLocaleTimeString() 
  };

  chrome.storage.local.get({ blockedLogs: [] }, (data) => {
    const logs = [logEntry, ...data.blockedLogs].slice(0, 30);
    chrome.storage.local.set({ blockedLogs: logs });
  });

  chrome.notifications.create({
    type: 'basic',
    iconUrl: 'icon.png',
    title: "⚠️ Security Block",
    message: `${reason} on ${hostname}`
  });
}

function blockSiteDNR(hostname) {
  const ruleId = Math.abs(hostname.split('').reduce((a, b) => ((a << 5) - a) + b.charCodeAt(0), 0)) % 10000 + 1;
  chrome.declarativeNetRequest.updateDynamicRules({
    addRules: [{
      id: ruleId,
      priority: 1,
      action: { type: 'block' },
      condition: { urlFilter: hostname, resourceTypes: ['main_frame'] }
    }],
    removeRuleIds: [ruleId]
  });
}