#!/bin/bash
# preinstall.sh — Pre-installation checks for DLP Agent .pkg
#
# Checks macOS version, prompts user if DLP Agent is already running (Windows-style),
# unloads existing services, and wipes old credentials for a fresh install.

set -e

MIN_MACOS="12"  # Monterey minimum

echo "[preinstall] Checking macOS version..."
OS_VERSION=$(sw_vers -productVersion | cut -d. -f1)
if [ "$OS_VERSION" -lt "$MIN_MACOS" ]; then
    echo "[preinstall] ❌ macOS $MIN_MACOS+ required. Found: $(sw_vers -productVersion)"
    exit 1
fi
echo "[preinstall] ✅ macOS version OK: $(sw_vers -productVersion)"

# Check if DLP Agent is already running and prompt user to stop & overwrite
if pgrep -x "dlp-agent" >/dev/null 2>&1 || pgrep -f "/Library/DLPAgent/dlp-agent" >/dev/null 2>&1 || [ -f "/Library/DLPAgent/dlp-agent" ]; then
    CONSOLE_USER=$(echo "show State:/Users/ConsoleUser" | scutil 2>/dev/null | awk '/Name :/ && !/loginwindow/ { print $3 }')
    if [ -z "$CONSOLE_USER" ]; then
        CONSOLE_USER=$(stat -f "%Su" /dev/console 2>/dev/null || echo "")
    fi
    CONSOLE_UID=$(id -u "$CONSOLE_USER" 2>/dev/null || echo "")

    if [ -n "$CONSOLE_UID" ] && [ "$CONSOLE_UID" -gt 500 ]; then
        echo "[preinstall] Existing DLP Agent detected. Asking user confirmation..."
        set +e
        DLG_OUT=$(launchctl asuser "$CONSOLE_UID" osascript -e 'activate' -e 'display dialog "DLP Security Agent is already running on this Mac.\n\nDo you want to stop the running agent, remove old data, and perform a fresh installation?" with title "DLP Agent Already Running" buttons {"Cancel", "Stop & Reinstall"} default button "Stop & Reinstall" with icon caution' 2>&1)
        DLG_RC=$?
        set -e
        if [ $DLG_RC -ne 0 ]; then
            if echo "$DLG_OUT" | grep -qiE "User canceled|-128"; then
                echo "[preinstall] ❌ Installation cancelled by user."
                exit 1
            fi
            echo "[preinstall] ⚠️ Could not display GUI prompt ($DLG_OUT); proceeding with Stop & Reinstall..."
        fi
    fi
fi

# Authorize clean shutdown for upgrade
mkdir -p "/Library/Application Support/DLPAgent"
echo "authorized" > "/Library/Application Support/DLPAgent/stop_authorized"

echo "[preinstall] Stopping and unloading existing services if present..."
DAEMON_PLIST="/Library/LaunchDaemons/com.dlpagent.daemon.plist"
if [ -f "$DAEMON_PLIST" ]; then
    launchctl bootout system "$DAEMON_PLIST" 2>/dev/null || true
    echo "[preinstall] Existing daemon unloaded."
fi

# Unload LaunchAgent for all active users
for UDIR in /Users/*; do
    UNAME=$(basename "$UDIR")
    if [ "$UNAME" != "Shared" ] && [ "$UNAME" != ".localized" ]; then
        UID_C=$(id -u "$UNAME" 2>/dev/null || echo 0)
        if [ "$UID_C" -gt 500 ]; then
            launchctl bootout "gui/$UID_C/com.dlpagent.agent" 2>/dev/null || true
        fi
    fi
done

# Kill any lingering dlp-agent processes
killall -9 dlp-agent 2>/dev/null || true

echo "[preinstall] Automatically cleaning old agent data & credentials for a 100% fresh setup..."
rm -rf "/Library/Application Support/DLPAgent"
rm -rf "/var/log/dlp-agent"/* 2>/dev/null || true

echo "[preinstall] Resetting any lingering system web proxies to restore Safari & system internet..."
for SERVICE in $(networksetup -listallnetworkservices 2>/dev/null | grep -v '\*' | grep -v '^An asterisk' || true); do
    networksetup -setwebproxystate "$SERVICE" off 2>/dev/null || true
    networksetup -setsecurewebproxystate "$SERVICE" off 2>/dev/null || true
done

# Clean any existing DLP entries in /etc/hosts
if [ -f "/etc/hosts" ]; then
    sed -i '' '/# DLP-AGENT-BLOCK/d' /etc/hosts 2>/dev/null || true
    dscacheutil -flushcache 2>/dev/null || true
fi

echo "[preinstall] Pre-install clean completed successfully. ✅"
