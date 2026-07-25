let lastScanData = null;

const switchTab = (tabId) => {
    document.querySelectorAll('.tab-link').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.tab-content-panel').forEach(el => el.classList.remove('active'));
    
    // Find the link by text content or index if needed, but here we'll just match the onclick
    const tabs = document.querySelectorAll('.tab-link');
    tabs.forEach(tab => {
        if (tab.getAttribute('onclick').includes(`'${tabId}'`)) {
            tab.classList.add('active');
        }
    });
    
    document.getElementById(tabId).classList.add('active');
};

const togglePostData = () => {
    const method = document.getElementById("method").value;
    const container = document.getElementById("postDataContainer");
    if (method === "POST") {
        container.classList.remove("d-none");
    } else {
        container.classList.add("d-none");
    }
    syncParameters();
};

const syncParameters = () => {
    const url = document.getElementById("url").value;
    const postData = document.getElementById("postData").value;
    const container = document.getElementById("parameterList");
    
    let params = new Set();
    
    // 1. Extract from URL
    try {
        const urlObj = new URL(url);
        urlObj.searchParams.forEach((val, key) => params.add(key));
    } catch (e) {}

    // 2. Extract from POST
    if (postData) {
        const trimmed = postData.trim();
        if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
            try {
                const json = JSON.parse(trimmed);
                if (typeof json === 'object') {
                    Object.keys(json).forEach(key => params.add(key));
                }
            } catch (e) {}
        } else {
            const usp = new URLSearchParams(trimmed);
            usp.forEach((val, key) => params.add(key));
        }
    }

    if (params.size === 0) {
        container.innerHTML = '<div class="text-muted x-small text-center py-2">No parameters detected.</div>';
        return;
    }

    const paramArray = Array.from(params);
    const riskyNames = ['id', 'user', 'uid', 'sid', 'token', 'pass', 'search', 'query', 'email', 'account'];
    
    container.innerHTML = paramArray.map(p => {
        const isRisky = riskyNames.some(r => p.toLowerCase().includes(r));
        return `
            <div class="param-item ${isRisky ? 'high-risk' : ''}" onclick="event.stopPropagation();">
                <input type="checkbox" class="param-check" id="p_${p}" value="${p}" checked>
                <label for="p_${p}" class="text-light x-small mb-0 ms-1" style="cursor: pointer;">${p}</label>
            </div>
        `;
    }).join('');
};

const toggleAllParams = (state) => {
    document.querySelectorAll('.param-check').forEach(cb => cb.checked = state);
};

const startScan = async () => {
    const url = document.getElementById("url").value;
    const risk = document.getElementById("risk").value;
    const level = document.getElementById("level").value;
    const table = document.getElementById("table").value;
    const tables = document.getElementById("tables").checked;
    const columns = document.getElementById("columns").checked;
    const dump = document.getElementById("dump").checked;
    const postData = document.getElementById("postData").value;
    const method = document.getElementById("method").value;
    
    // Targeted Parameters
    const testParameters = Array.from(document.querySelectorAll('.param-check:checked')).map(cb => cb.value);
    
    // We'll capture custom headers from a global state if imported
    const customHeaders = window.importedHeaders || [];

    // Auth Config
    const authEnabled = document.getElementById("authEnabled").checked;
    const authData = {
        enabled: authEnabled,
        method: document.getElementById("authMethod").value,
        loginUrl: document.getElementById("loginUrl").value,
        userField: document.getElementById("userField").value,
        passField: document.getElementById("passField").value,
        username: document.getElementById("username").value,
        password: document.getElementById("password").value,
        manualCookie: document.getElementById("manualCookie").value
    };

    if (!url) {
        showStatus("Please enter a target URL", "error");
        return;
    }

    // UI Updates
    const btn = document.querySelector(".btn-cyber");
    const indicator = document.querySelector(".scanning-indicator");
    const logsEl = document.getElementById("logs");
    const statusPill = document.getElementById("scanStatusPill");
    const targetDisplay = document.getElementById("targetDisplay");
    const downloadBtn = document.getElementById("downloadPdf");
    
    btn.disabled = true;
    btn.innerText = "SCANNING...";
    indicator.classList.add("active");
    downloadBtn.classList.add("d-none");
    statusPill.className = "status-pill status-check";
    statusPill.innerText = "SCANNING...";
    targetDisplay.innerText = url;
    logsEl.innerHTML = '<span style="color: #94a3b8">[SYSTEM] Initiating SQLMap core...</span>\n';

    try {
        const response = await fetch("/scan", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url, risk, level, table, tables, columns, dump, authData, postData, method, customHeaders, testParameters })
        });

        if (!response.ok) {
            const errData = await response.json();
            throw new Error(errData.error || "Scan failed");
        }

        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let logs = "";

        while (true) {
            const { value, done } = await reader.read();
            if (done) break;

            const chunk = decoder.decode(value, { stream: true });
            
            // Filter out the final JSON marker if it's in this chunk
            if (chunk.includes("__FINAL_JSON__:")) {
                const parts = chunk.split("__FINAL_JSON__:");
                logs += parts[0];
                logsEl.innerText = logs;
                logsEl.scrollTop = logsEl.scrollHeight;

                try {
                    const finalJson = JSON.parse(parts[1].trim());
                    lastScanData = { ...finalJson, url: url, timestamp: new Date().toLocaleString() };
                    updateUI(finalJson, logs);
                } catch (e) {
                    console.error("Failed to parse final JSON", e);
                }
            } else {
                logs += chunk;
                logsEl.innerText = logs;
                logsEl.scrollTop = logsEl.scrollHeight;
            }
        }
        
        downloadBtn.classList.remove("d-none");
        showStatus("Scan completed successfully", "success");
    } catch (err) {
        console.error(err);
        showStatus(err.message, "error");
        logsEl.innerHTML += `\n<span style="color: var(--error)">[!] Error: ${err.message}</span>`;
        statusPill.className = "status-pill status-vuln";
        statusPill.innerText = "ERROR";
    } finally {
        btn.disabled = false;
        btn.innerText = "START SCAN";
        indicator.classList.remove("active");
    }
};

const updateUI = (summary, logs) => {
    const logsEl = document.getElementById("logs");
    const statusPill = document.getElementById("scanStatusPill");
    
    // Update Terminal
    logsEl.innerText = logs;
    logsEl.scrollTop = logsEl.scrollHeight;

    // Update Status Pill
    if (summary.status === "Insecure") {
        statusPill.className = "status-pill status-vuln";
        statusPill.innerText = "VULNERABLE";
    } else {
        statusPill.className = "status-pill status-check";
        statusPill.innerText = "SECURE";
    }

    // Update Overview Tab
    document.getElementById("summary").innerHTML = `
        <div class="row fade-in">
            <div class="col-md-6">
                <div class="mb-3">
                    <label class="text-vibrant small text-uppercase mb-1">Back-end DBMS</label>
                    <div class="fw-bold fs-5 text-accent">${summary.dbms}</div>
                </div>
            </div>
            <div class="col-md-6">
                <div class="mb-3">
                    <label class="text-vibrant small text-uppercase mb-1">Target Assessment</label>
                    <div class="fw-bold fs-5 ${summary.status === 'Insecure' ? 'text-danger' : 'text-success'}">${summary.status}</div>
                </div>
            </div>
        </div>
    `;

    // Update Vulnerabilities Tab
    const vulnList = document.getElementById("vulnList");
    if (summary.injections.length === 0) {
        vulnList.innerHTML = `<div class="p-3 text-center text-muted">No specific injection points identified.</div>`;
    } else {
        vulnList.innerHTML = summary.injections.map(inj => `
            <div class="vuln-card fade-in">
                <div class="d-flex justify-content-between mb-2">
                    <span class="vuln-badge">${inj.type || 'SQL injection'}</span>
                    <span class="text-vibrant small">${inj.parameter || 'N/A'}</span>
                </div>
                <h6 class="fw-bold text-white mb-2">${inj.title || 'Vulnerability Found'}</h6>
                <div class="mt-3">
                    <label class="text-muted small text-uppercase">Payload</label>
                    <div class="bg-dark p-2 rounded small text-accent border border-secondary mt-1" style="font-family: 'JetBrains Mono'">
                        ${inj.payload || 'N/A'}
                    </div>
                </div>
            </div>
        `).join('');
    }

    // Update Data Tab
    const dataList = document.getElementById("dataList");
    if (summary.extracted_data.length === 0) {
        dataList.innerHTML = `<div class="p-3 text-center text-muted w-100">No structured data extracted. Check raw logs for details.</div>`;
    } else {
        dataList.innerHTML = summary.extracted_data.map(table => `
            <div class="data-table-container fade-in">
                <h6>${table.title}</h6>
                <div class="table-responsive">
                    <table class="table table-cyber mb-0">
                        <thead>
                            <tr>
                                ${table.headers.map(h => `<th>${h}</th>`).join('')}
                            </tr>
                        </thead>
                        <tbody>
                            ${table.rows.map(row => `
                                <tr>
                                    ${row.map(cell => `<td>${cell}</td>`).join('')}
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        `).join('');
    }
};

const generatePDF = () => {
    if (!lastScanData) return;

    const { jsPDF } = window.jspdf;
    const doc = new jsPDF();
    const pageWidth = doc.internal.pageSize.getWidth();

    // Header
    doc.setFillColor(10, 14, 20); // Dark background for header
    doc.rect(0, 0, pageWidth, 40, 'F');
    
    doc.setTextColor(0, 255, 127); // Cyber Green
    doc.setFontSize(22);
    doc.setFont("helvetica", "bold");
    doc.text("SQLMap PRO Security Audit Report", 15, 25);
    
    doc.setTextColor(255, 255, 255);
    doc.setFontSize(10);
    doc.text(`Report Generated: ${lastScanData.timestamp}`, 15, 34);

    // Section 1: Target Overview
    doc.setTextColor(0, 0, 0);
    doc.setFontSize(14);
    doc.text("1. Target Overview", 15, 55);
    doc.setDrawColor(0, 255, 127);
    doc.line(15, 57, 195, 57);

    doc.setFontSize(11);
    doc.setFont("helvetica", "normal");
    const overviewData = [
        ["Target URL", lastScanData.url],
        ["Back-end DBMS", lastScanData.dbms],
        ["Security Status", lastScanData.status.toUpperCase()]
    ];
    
    doc.autoTable({
        startY: 62,
        body: overviewData,
        theme: 'grid',
        headStyles: { fillColor: [0, 255, 127], textColor: [0, 0, 0] },
        styles: { fontSize: 10, cellPadding: 5 }
    });

    // Section 2: Vulnerabilities
    doc.setFontSize(14);
    doc.setFont("helvetica", "bold");
    doc.text("2. Detected Vulnerabilities", 15, doc.lastAutoTable.finalY + 15);
    doc.line(15, doc.lastAutoTable.finalY + 17, 195, doc.lastAutoTable.finalY + 17);

    if (lastScanData.injections.length === 0) {
        doc.setFontSize(10);
        doc.setFont("helvetica", "italic");
        doc.text("No SQL injection vulnerabilities were positively identified during this scan session.", 15, doc.lastAutoTable.finalY + 25);
    } else {
        const vulnData = lastScanData.injections.map(inj => [
            inj.parameter || 'N/A',
            inj.type || 'N/A',
            inj.title || 'N/A'
        ]);

        doc.autoTable({
            startY: doc.lastAutoTable.finalY + 22,
            head: [['Parameter', 'Type', 'Attack Title']],
            body: vulnData,
            theme: 'striped',
            headStyles: { fillColor: [255, 71, 87] },
            styles: { fontSize: 9 }
        });
    }

    // Section 3: Extracted Data
    if (lastScanData.extracted_data && lastScanData.extracted_data.length > 0) {
        doc.addPage();
        doc.setFontSize(14);
        doc.setFont("helvetica", "bold");
        doc.text("3. Extracted Data Tables", 15, 20);
        doc.line(15, 22, 195, 22);

        let currentY = 30;
        lastScanData.extracted_data.forEach((table, index) => {
            if (currentY > 250) {
                doc.addPage();
                currentY = 20;
            }

            doc.setFontSize(11);
            doc.setTextColor(0, 102, 204);
            doc.text(`Table ${index + 1}: ${table.title}`, 15, currentY);
            
            doc.autoTable({
                startY: currentY + 5,
                head: [table.headers],
                body: table.rows,
                theme: 'grid',
                styles: { fontSize: 8, overflow: 'linebreak' },
                headStyles: { fillColor: [60, 60, 60] }
            });
            
            currentY = doc.lastAutoTable.finalY + 15;
        });
    }

    // Footer
    const pageCount = doc.internal.getNumberOfPages();
    for (let i = 1; i <= pageCount; i++) {
        doc.setPage(i);
        doc.setFontSize(8);
        doc.setTextColor(150);
        doc.text(`SQLMap PRO - Confidential Security Report - Page ${i} of ${pageCount}`, pageWidth / 2, 287, { align: "center" });
    }

    doc.save(`SQLMap_Report_${new Date().getTime()}.pdf`);
};

const showStatus = (msg, type) => {
    const statusEl = document.createElement("div");
    statusEl.className = `fixed-top m-3 p-3 glass-card fade-in text-center ${type === 'error' ? 'text-danger' : 'text-accent'}`;
    statusEl.style.zIndex = "10000";
    statusEl.style.maxWidth = "400px";
    statusEl.style.left = "50%";
    statusEl.style.transform = "translateX(-50%)";
    statusEl.innerText = msg;
    
    document.body.appendChild(statusEl);
    setTimeout(() => statusEl.remove(), 4000);
};

// --- Raw Request Parser (Burp Suite Integration) ---
const parseAndApplyBurp = () => {
    const raw = document.getElementById("rawRequest").value.trim();
    if (!raw) {
        showStatus("Please paste a raw HTTP request first", "error");
        return;
    }

    try {
        const lines = raw.split(/\r?\n/);
        if (lines.length < 1) throw new Error("Invalid request format");

        // 1. Parsing Request Line (e.g., POST /api/v1/user HTTP/1.1)
        const firstLineParts = lines[0].split(" ");
        if (firstLineParts.length < 2) throw new Error("Invalid HTTP request line");
        
        const method = firstLineParts[0].toUpperCase();
        const path = firstLineParts[1];

        // 2. Parsing Headers
        let host = "";
        let cookie = "";
        let headers = [];
        let bodyStartIdx = -1;

        for (let i = 1; i < lines.length; i++) {
            const line = lines[i].trim();
            if (line === "" && i > 0) {
                bodyStartIdx = i + 1;
                break;
            }

            const sepIdx = line.indexOf(":");
            if (sepIdx !== -1) {
                const key = line.substring(0, sepIdx).trim();
                const value = line.substring(sepIdx + 1).trim();
                const keyLower = key.toLowerCase();

                if (keyLower === "host") host = value;
                else if (keyLower === "cookie") cookie = { val: value, index: i };
                else {
                    headers.push(`${key}: ${value}`);
                }
            }
        }

        // Handle case where no blank line is found but there is content
        if (bodyStartIdx === -1 && lines.length > 1) {
             // Search for first line that doesn't look like a header
             for(let i=1; i<lines.length; i++) {
                 if(!lines[i].includes(":") && lines[i].trim() !== "") {
                     bodyStartIdx = i;
                     break;
                 }
             }
        }

        // 3. Extracting Body (POST Data)
        let body = "";
        if (bodyStartIdx !== -1 && bodyStartIdx < lines.length) {
            body = lines.slice(bodyStartIdx).join("\n");
        }

        // 4. Applying to UI
        if (!host) {
            // Try to extract host from path if it's a full URL
            try {
                const u = new URL(path);
                host = u.host;
            } catch(e) {
                throw new Error("Host header not found and path is not a full URL");
            }
        }

        const scheme = (host.includes(":443") || host.toLowerCase().includes("https") || raw.toLowerCase().includes("https://")) ? "https://" : "http://";
        let fullUrl = path.startsWith("http") ? path : scheme + host + path;

        document.getElementById("url").value = fullUrl;
        document.getElementById("method").value = method;
        document.getElementById("postData").value = body;
        document.getElementById("manualCookie").value = typeof cookie === 'object' ? cookie.val : cookie;
        
        // Store remaining headers globally for startScan
        window.importedHeaders = headers;

        // Visual Feedback
        togglePostData();
        syncParameters();
        showStatus("Request parsed and applied successfully!", "success");
        
        // Auto-switch back to Overview
        setTimeout(() => switchTab('overview'), 1000);

    } catch (err) {
        showStatus("Parsing Error: " + err.message, "error");
        console.error(err);
    }
};

const clearHistory = async () => {
    if (!confirm("Are you sure you want to PERMANENTLY delete all scan history and log files?")) return;

    try {
        const response = await fetch("/clear-history", { method: "POST" });
        const data = await response.json();
        
        if (response.ok) {
            showStatus("History cleared successfully", "success");
            setTimeout(() => location.reload(), 1500);
        } else {
            throw new Error(data.error || "Failed to clear history");
        }
    } catch (err) {
        showStatus(err.message, "error");
    }
};

// Initialize
document.addEventListener("DOMContentLoaded", () => {
    if (document.getElementById("method")) {
        togglePostData();
        syncParameters();
    }
});

// Bind enter key
document.addEventListener("keypress", (e) => {
    if (e.key === "Enter") {
        const urlInput = document.getElementById("url");
        if (urlInput && document.activeElement === urlInput) {
            startScan();
        }
    }
});