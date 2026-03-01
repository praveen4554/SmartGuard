(function() {
  console.log("🛡️ [Smart Guard] Deep Content Scanning Active.");

  document.addEventListener('change', async (event) => {
    if (event.target.type === 'file' && event.target.files.length > 0) {
      const file = event.target.files[0];
      const host = window.location.hostname;

      // Skip Deep Scan for official government sites
      if (host.endsWith('.gov')) return;

      console.log(`🔍 [Smart Guard] Deep scanning file: ${file.name}...`);

      const reader = new FileReader();
      reader.onload = function(e) {
        const fileData = e.target.result.substring(0, 3000); // Send snippet to AI

        chrome.runtime.sendMessage({
          action: "verify_id_upload",
          fileName: file.name,
          fileContent: fileData, // The actual data inside the file
          hostname: host
        }, (response) => {
          if (response?.block) {
            event.target.value = ""; // Clear input immediately
            alert(`🛑 SECURITY BLOCK: Gemini AI detected sensitive personal info (ID/DL/SSN) inside "${file.name}". Uploads to ${host} are restricted.`);
          }
        });
      };

      // Read as text to find sensitive strings/patterns
      reader.readAsText(file);
    }
  }, true);

  // General page analysis
  function runAnalysis() {
    const text = document.body.innerText.substring(0, 1200);
    if (!text || window.location.hostname === "") return;
    chrome.runtime.sendMessage({ action: "analyze_content", hostname: window.location.hostname, content: text });
  }

  if (document.readyState === 'complete') runAnalysis();
  else window.addEventListener('load', runAnalysis);
})();