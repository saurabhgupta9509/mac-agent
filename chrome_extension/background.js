/**
 * DLP Security Extension - background.js (Cross-Browser MV3: Chrome, Edge, Brave, Safari)
 *
 * Implements all 3 Web Policies:
 * 1. WEB_URL_BLOCK       -> Instant tab redirect to blocked.html + declarativeNetRequest + alert
 * 2. WEB_MONITOR_HISTORY -> Reports visited URLs via Native Messaging to /api/agent/web-history-detailed
 * 3. WEB_PARTIAL_ACCESS  -> Blocks uploads (via content.js/inject.js) and downloads (via downloads.onCreated)
 */

const api = globalThis.browser ?? globalThis.chrome;
const HOST_NAME = "com.dlp.agent";

let port = null;
let blockedDomains = [];
let partialAccessDomains = [];
let monitorEnabled = false;
let lastLoggedUrlByTab = new Map();

function detectBrowserName() {
    try {
        const extUrl = api.runtime.getURL("");
        if (extUrl.startsWith("safari-web-extension://")) return "Safari";
        const ua = (typeof navigator !== "undefined" && navigator.userAgent) ? navigator.userAgent : "";
        if (ua.includes("Edg/")) return "Microsoft Edge";
        if (ua.includes("Firefox/")) return "Firefox";
    } catch (_) {}
    return "Google Chrome";
}

const BROWSER_NAME = detectBrowserName();

// ── 1. Native Messaging Connection to dlp-agent ──────────────────────────────
function connectNative() {
    try {
        port = api.runtime.connectNative(HOST_NAME);

        port.onMessage.addListener((msg) => {
            if (!msg || typeof msg !== "object") return;

            if (msg.type === "policy_snapshot") {
                blockedDomains = Array.isArray(msg.blockedDomains) ? msg.blockedDomains : [];
                partialAccessDomains = Array.isArray(msg.partialAccessDomains) ? msg.partialAccessDomains : [];
                monitorEnabled = Boolean(msg.monitorEnabled);
                api.storage.local.set({ blockedDomains, partialAccessDomains, monitorEnabled });
                syncDynamicBlockRules();
                enforceBlocklistOnAllTabs();
            } else if (msg.type === "blocklist_update" && Array.isArray(msg.domains)) {
                blockedDomains = msg.domains;
                api.storage.local.set({ blockedDomains });
                syncDynamicBlockRules();
                enforceBlocklistOnAllTabs();
            } else if (msg.type === "partial_access_update" && Array.isArray(msg.domains)) {
                partialAccessDomains = msg.domains;
                api.storage.local.set({ partialAccessDomains });
            } else if (msg.type === "monitor_update") {
                monitorEnabled = Boolean(msg.enabled);
                api.storage.local.set({ monitorEnabled });
            } else if (msg.action === "close_tab" && msg.tabId) {
                api.tabs.remove(msg.tabId).catch(() => {});
            }
        });

        port.onDisconnect.addListener(() => {
            port = null;
            setTimeout(connectNative, 5000);
        });

        port.postMessage({ type: "get_policy" });
    } catch (_) {
        port = null;
        setTimeout(connectNative, 5000);
    }
}

function sendNativeEvent(payload) {
    try {
        if (!port) connectNative();
        if (port) {
            port.postMessage(payload);
        }
    } catch (_) {}
}

// Load cached state & connect immediately, plus refresh policies every 15s
api.storage.local.get(["blockedDomains", "partialAccessDomains", "monitorEnabled"], (data) => {
    if (Array.isArray(data?.blockedDomains)) blockedDomains = data.blockedDomains;
    if (Array.isArray(data?.partialAccessDomains)) partialAccessDomains = data.partialAccessDomains;
    if (typeof data?.monitorEnabled === "boolean") monitorEnabled = data.monitorEnabled;
    syncDynamicBlockRules();
});

connectNative();
setInterval(() => {
    sendNativeEvent({ type: "get_policy" });
}, 15000);

// ── 2. Domain Matching Helpers ───────────────────────────────────────────────
function normalizeHost(rawUrl) {
    try {
        const parsed = new URL(rawUrl);
        return parsed.hostname.toLowerCase().replace(/^www\./, "");
    } catch (_) {
        return "";
    }
}

function matchesDomainList(host, list) {
    if (!host || !Array.isArray(list)) return false;
    return list.some((entry) => {
        const clean = String(entry || "")
            .toLowerCase()
            .trim()
            .replace(/^https?:\/\//, "")
            .split("/")[0]
            .replace(/^www\./, "");
        return clean && (host === clean || host.endsWith("." + clean));
    });
}

// ── 3. DeclarativeNetRequest Sync (Works in Chrome MV3 & Safari MV3) ─────────
function syncDynamicBlockRules() {
    if (!api.declarativeNetRequest || !api.declarativeNetRequest.updateDynamicRules) return;

    api.declarativeNetRequest.getDynamicRules((existing) => {
        const removeRuleIds = (existing || []).map((r) => r.id);
        const addRules = [];
        let ruleId = 1;

        for (const entry of blockedDomains) {
            const domain = String(entry || "")
                .toLowerCase()
                .trim()
                .replace(/^https?:\/\//, "")
                .split("/")[0]
                .replace(/^www\./, "");
            if (!domain) continue;
            addRules.push({
                id: ruleId++,
                priority: 1,
                action: {
                    type: "redirect",
                    redirect: { extensionPath: "/blocked.html" }
                },
                condition: {
                    urlFilter: `||${domain}^`,
                    resourceTypes: ["main_frame"]
                }
            });
        }

        api.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules }).catch(() => {});
    });
}

// ── 4. Web URL Blocking & Web Activity Monitoring ────────────────────────────
function reportWebEvent(url, action, blocked, fileInfo = "") {
    sendNativeEvent({
        type: "web_event",
        url,
        browser: BROWSER_NAME,
        action,
        blocked,
        fileInfo,
        timestamp: new Date().toISOString()
    });
}

function checkAndEnforceTab(tabId, url) {
    if (
        !url ||
        url.startsWith("chrome://") ||
        url.startsWith("edge://") ||
        url.startsWith("about:") ||
        url.startsWith("chrome-extension://") ||
        url.startsWith("safari-web-extension://")
    ) {
        return;
    }

    const host = normalizeHost(url);
    if (!host) return;

    if (matchesDomainList(host, blockedDomains)) {
        reportWebEvent(url, "BLOCKED_ACCESS", true, `Blocked domain: ${host}`);
        const blockPageUrl = api.runtime.getURL("blocked.html") + "?url=" + encodeURIComponent(url);
        api.tabs.update(tabId, { url: blockPageUrl }).catch(() => {
            api.tabs.remove(tabId).catch(() => {});
        });
        return;
    }

    if (monitorEnabled && lastLoggedUrlByTab.get(tabId) !== url) {
        lastLoggedUrlByTab.set(tabId, url);
        reportWebEvent(url, "BROWSE", false, "");
    }
}

api.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    const targetUrl = changeInfo.url || (changeInfo.status === "complete" ? tab?.url : null);
    if (targetUrl) {
        checkAndEnforceTab(tabId, targetUrl);
    }
});

api.tabs.onActivated.addListener((activeInfo) => {
    api.tabs.get(activeInfo.tabId, (tab) => {
        if (tab && tab.url) {
            checkAndEnforceTab(tab.id, tab.url);
        }
    });
});

api.tabs.onRemoved.addListener((tabId) => {
    lastLoggedUrlByTab.delete(tabId);
});

function enforceBlocklistOnAllTabs() {
    api.tabs.query({}, (tabs) => {
        for (const tab of tabs || []) {
            if (tab.id && tab.url) {
                checkAndEnforceTab(tab.id, tab.url);
            }
        }
    });
}

// ── 5. Partial Access: Download Blocking + Upload Alert Relay ────────────────
if (api.downloads && api.downloads.onCreated) {
    api.downloads.onCreated.addListener((item) => {
        const sourceUrl = item.url || item.referrer || "";
        const host = normalizeHost(sourceUrl);
        if (matchesDomainList(host, partialAccessDomains)) {
            api.downloads.cancel(item.id, () => {
                if (api.downloads.erase) {
                    api.downloads.erase({ id: item.id }, () => {});
                }
            });
            reportWebEvent(sourceUrl, "DOWNLOAD", true, item.filename || "Blocked file download");
        }
    });
}

api.runtime.onMessage.addListener((msg, sender) => {
    if (msg && msg.type === "dlp_partial_blocked") {
        const url = msg.url || sender?.tab?.url || "";
        reportWebEvent(url, msg.action || "UPLOAD", true, msg.reason || "Blocked upload");
    }
});
