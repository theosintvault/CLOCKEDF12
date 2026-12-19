# CLOCKEDF12

CLOCKEDF12 is a Chromium Manifest V3 extension for user-initiated browser investigations. It captures page and network evidence, analyzes structured data, ranks findings, and supports evidence search from the browser side panel.

## Install from source

1. Download or clone this repository.
2. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge.
3. Enable Developer mode.
4. Select **Load unpacked** and choose the repository root.
5. Open the extension side panel from the toolbar.

The extension is not represented as a published store listing in this repository. Install from source only after reviewing the code and permissions.

## Source layout

- `manifest.json`: Manifest V3 configuration
- `background.js`: service worker and DevTools Protocol capture
- `panel.html`, `panel.js`, `panel.css`: side panel interface
- `js/`: extraction, classification, evidence, ranking, explanation, and pivot modules
- `icons/`: extension icons
- `store/`: store listing and privacy materials
- `store-assets/`: screenshots prepared for store materials

## Validation

The GitHub Actions workflow parses the manifest and checks JavaScript syntax with Node.js. Run the same checks locally:

```sh
node --check background.js
node --check panel.js
find js -name '*.js' -print0 | xargs -0 -n1 node --check
```

## Permissions and data

The extension requests browser debugging, side panel, cookies, storage, scripting, tabs, downloads, alarms, and broad host access. Review `manifest.json` and `store/PERMISSIONS.md` before installation. Captured evidence may contain sensitive information. Keep local profiles and exported evidence protected.

## Security

Report vulnerabilities privately using the process in `SECURITY.md`. Do not include credentials, session tokens, or private evidence in public issues.
