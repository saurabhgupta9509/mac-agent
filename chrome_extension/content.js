/**
 * DLP Security Extension - content.js (Cross-Browser MV3: Chrome, Edge, Brave, Safari)
 */
(function() {
    "use strict";

    const api = globalThis.browser ?? globalThis.chrome;
    const currentHost = window.location.hostname.toLowerCase().replace(/^www\./, "");
    if (!currentHost) return;

    function injectHooksIfMatched(domains) {
        const isMonitored = (domains || []).some((d) => {
            const p = String(d || "")
                .toLowerCase()
                .trim()
                .replace(/^https?:\/\//, "")
                .split("/")[0]
                .replace(/^www\./, "");
            return p && (currentHost === p || currentHost.endsWith("." + p));
        });

        if (isMonitored && !document.documentElement.hasAttribute("data-dlp-hooked")) {
            document.documentElement.setAttribute("data-dlp-hooked", "true");
            try {
                const script = document.createElement("script");
                script.src = api.runtime.getURL("inject.js");
                script.setAttribute("data-dlp", "true");
                (document.head || document.documentElement).appendChild(script);
                script.remove();
            } catch (e) {
                console.error("[DLP] Hook injection failed:", e);
            }
        }
    }

    api.storage.local.get(["partialAccessDomains"], (data) => {
        injectHooksIfMatched(data?.partialAccessDomains || []);
    });

    if (api.storage && api.storage.onChanged) {
        api.storage.onChanged.addListener((changes, area) => {
            if (area === "local" && changes.partialAccessDomains) {
                injectHooksIfMatched(changes.partialAccessDomains.newValue || []);
            }
        });
    }

    // Relay blocked upload events from page-context inject.js to background.js
    window.addEventListener("message", (event) => {
        if (event.source === window && event.data && event.data.source === "DLP_INJECT") {
            api.runtime.sendMessage({
                type: "dlp_partial_blocked",
                action: "UPLOAD",
                reason: event.data.reason || "Blocked upload",
                url: window.location.href
            });
        }
    });
})();
