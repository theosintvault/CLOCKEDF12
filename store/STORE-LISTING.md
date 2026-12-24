# CLOCKEDF12 store listing

## Title

CLOCKEDF12

## Short summary

Browser evidence capture for investigators. Records page traffic and data during a scan you start.

## Full description

CLOCKEDF12 records technical evidence from a browser tab you choose to inspect.

Start a scan and the extension captures network requests and responses, structured response data, scripts, comments, page metadata, browser storage, console output, WebSocket frames, page changes, and interactions on that tab.

The side panel groups findings by category and investigative priority. Open a finding to view the captured request, response, script, storage record, or other source. Search across the captured evidence to find a term or pattern and open the matching record.

The extension can also open supported public lookups, including registration data, DNS records, certificate transparency results, and web archives. A lookup result is a lead to check, not a finding about a person's identity.

Captured evidence is stored locally in the browser. The extension does not send captured page content, cookies, tokens, or credentials to The OSINT Vault. Optional public lookups send the public value being checked to the relevant service.

Built by The OSINT Vault.

## Category

Chrome Web Store: Developer Tools

Microsoft Edge Add-ons: Developer Tools

## Language

English

## Screenshots

Use screenshots captured from the current extension build. Store image size: 1280 x 800.

1. `screenshots/findings.png`: findings list.
2. `screenshots/evidence.png`: captured response and structured data.
3. `screenshots/search.png`: evidence search and opened match.

## Submission declarations

- Single purpose: capture and inspect technical evidence from a browser tab selected by the user.
- Remote code: none.
- Evidence storage: local extension storage and IndexedDB.
- Outbound requests: optional public lookups. Captured page content and browser credentials are not sent.
