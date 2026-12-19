# CLOCKEDF12 store listing materials

Everything below is written from the extension's actual, tested behavior. Do
not publish a claim that has not been verified in the current build.

## Title (both stores)

CLOCKEDF12

## Short summary (Chrome limit: 132 characters)

DevTools evidence for investigators. Records what a page actually sent your
browser, explains it, and follows supported leads.

(129 characters)

## Full description (both stores)

CLOCKEDF12 performs the technical examination an experienced investigator
would run through browser developer tools, then organizes the evidence so you
do not have to read raw network logs.

While a scan runs on a tab, CLOCKEDF12 records every request and response,
indexes every structured field in every API response, reads browser storage,
collects scripts, comments, metadata, and site configuration files, recovers
source maps where they are actually published, observes page changes with
before-and-after values, and correlates your clicks with the traffic that
followed.

Findings are organized into six categories and ranked by investigative
priority, with a one-sentence reason for every rank. Clicking a finding opens
the original captured evidence: the full request and response, the script with
line numbers, the storage record, the recovered source file. A dropdown
explains each finding in plain language. A global search runs any term, exact
phrase, or pattern across everything captured and opens each match in its
original source.

When a finding supports it, CLOCKEDF12 follows the lead: registration records,
public DNS, certificate transparency, public archives, and cross-record
comparison. Outcomes are labeled honestly, including failed lookups and empty
results. A lead is presented as a lead, never as proof.

CLOCKEDF12 runs entirely in your browser. Captured evidence stays on your
machine. The only outbound requests the extension makes are the public
follow-up lookups described above, and those never include your credentials,
cookies, or tokens.

Built by The OSINT Vault.

## Category

Chrome Web Store: Developer Tools
Microsoft Edge Add-ons: Developer Tools

## Language

English

## Screenshots (1280 x 800, captured from the actual extension)

1. screenshots/findings.png - findings list with priority ranking and
   quick insights
2. screenshots/evidence.png - captured API response with headers and
   structured JSON
3. screenshots/search.png - global evidence search with a match opened in
   its original source

## Declarations to expect during submission

- Single purpose: examining and organizing the technical evidence a browser
  receives while the user inspects a page.
- Remote code: none. The extension contains no remotely hosted code.
- Data usage: no data is collected, transmitted, sold, or shared. Evidence is
  stored locally. Public follow-up lookups (RDAP, DNS, certificate
  transparency, web archives) are the only outbound requests and carry no
  credentials.
