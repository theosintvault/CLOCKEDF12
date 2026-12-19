# CLOCKEDF12 privacy policy

This text reflects what the extension actually does in the current build. A
public URL for this policy is required at submission time; hosting it on
theosintvault.io is the remaining manual step.

## What CLOCKEDF12 collects

CLOCKEDF12 records technical information that a website sends to your own
browser while you run a scan on a tab you chose: network requests and
responses, structured data, scripts, page metadata, comments, browser storage
contents, console output, WebSocket frames, page changes, and your clicks and
form submissions on that tab during the scan.

This can include sensitive values the site sent to your browser, such as
session tokens. Those values are shown to you in full because they are your
own browser's evidence, the same content the built-in developer tools would
show.

## Where it goes

Nowhere. Captured evidence is stored locally on your device in extension
storage and IndexedDB. It is never transmitted to The OSINT Vault or any other
party. There is no account, no analytics, no telemetry, and no remote code.

## Outbound requests

The only outbound requests the extension initiates on its own are optional
public follow-up lookups: RDAP registration records, public DNS, certificate
transparency logs, and public web archives. These requests contain only the
public value being looked up (a domain, an address, a username). They never
contain cookies, tokens, credentials, or captured page content.

## Deletion

Clearing a session in the panel removes the stored evidence for that tab.
Removing the extension removes all remaining local data.

## Contact

The OSINT Vault: https://theosintvault.io
