# CLOCKEDF12

Source release: **v1.6.0**.

CLOCKEDF12 is a Chromium Manifest V3 browser extension for user-initiated browser investigations. It captures page and network evidence, analyzes structured data, ranks findings, and provides search and supported public-source pivots from the side panel.

## Install from source

1. Clone this repository.
2. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge.
3. Enable Developer mode.
4. Select **Load unpacked** and choose this repository's root directory.
5. Open CLOCKEDF12 from the browser toolbar.

Keep the repository directory in place while the extension is installed. Reload the extension after updating its source.

## Source layout

- `manifest.json`: Manifest V3 configuration
- `background.js`: extension service worker
- `panel.html`, `panel.js`, `panel.css`: side panel
- `js/`: extraction, classification, evidence, ranking, explanation, and pivot modules
- `icons/`: extension icons
- `store/`: listing, privacy, permissions, and publishing material
- `store-assets/`: store screenshots

## Validation

GitHub Actions validates the manifest, checks referenced source and icon files, parses all JavaScript modules, and runs ESLint checks on every push to `main` and every pull request.

Run the syntax checks locally with:

```sh
node --input-type=module --check < background.js
node --input-type=module --check < panel.js
find js -type f -name '*.js' -print0 | while IFS= read -r -d '' file; do
  node --input-type=module --check < "$file"
done
```

## Permissions and evidence

Review `manifest.json` and `store/PERMISSIONS.md` before installing. Captured browser evidence may include sensitive information. Keep local profiles and exported evidence protected.

## Security

Report vulnerabilities privately using the process in `SECURITY.md`. Do not include credentials, session tokens, or private evidence in public issues.
