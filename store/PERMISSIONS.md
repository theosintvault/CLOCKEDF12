# CLOCKEDF12 permission justifications

Each entry states what the permission does in the current build. Store review
forms ask for these almost verbatim.

## debugger

Core function. CLOCKEDF12 attaches the Chrome DevTools Protocol to the tab
the user selected, only while a scan is running, to record network requests
and responses, read response bodies, observe console output, and capture
WebSocket frames. The debugger is detached the moment the scan stops. Chrome
displays its standard infobar during attachment.

## sidePanel

The extension's interface lives in the browser side panel.

## cookies

Reads cookies for the scanned origin so stored sessions and identifiers can be
shown as evidence. Cookies are displayed locally and never transmitted.

## storage

Persists scan sessions and findings locally so they survive a service worker
restart. Nothing is synced or sent anywhere.

## scripting

Registers a temporary content script on the scanned origin, only while a scan
is active, to observe page changes and user interactions with before-and-after
values. The script is unregistered when the scan stops.

## tabs

Identifies the tab being scanned and opens ordinary, non-state-changing
public URLs in a new tab when the user explicitly clicks to open one.

## downloads

Saves the investigation export file locally when the user requests it.

## Host permissions: all URLs

A scan can run on any page the user chooses to inspect, and follow-up lookups
contact public data services. The extension does not run on any page unless
the user starts a scan on that tab. There is no background monitoring, no
default activation, and no data collection outside an active, user-started
scan.
