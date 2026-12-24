# CLOCKEDF12

CLOCKEDF12 is a Chromium Manifest V3 extension for examining what a page sends to your browser while you inspect it.

Start a scan on a tab. The extension records network requests and responses, reads page and browser data available through its permissions, and shows the captured material in the side panel. It can search the captured evidence and open a finding at its source. Supported public lookups can be started from findings.

## Install from source

1. Clone this repository.
2. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge.
3. Turn on Developer mode.
4. Select **Load unpacked** and choose the repository directory.
5. Open CLOCKEDF12 from the browser toolbar.

Keep the directory in place while the extension is installed. Reload the extension after changing its source.

## Source files

- `manifest.json`: extension name, version, permissions, and entry points.
- `background.js`: extension service worker.
- `panel.html`, `panel.js`, `panel.css`: side panel.
- `js/`: evidence capture, parsing, classification, and pivot code.
- `store/`: permission, privacy, and store listing text.
- `store-assets/`: store screenshots and images.

## Check the source

GitHub Actions checks the manifest and referenced files, parses the JavaScript modules, and runs ESLint.

Run the syntax checks locally:

```sh
node --input-type=module --check < background.js
node --input-type=module --check < panel.js
find js -type f -name '*.js' -print0 | while IFS= read -r -d '' file; do
  node --input-type=module --check < "$file"
done
```

Read `manifest.json` and [store/PERMISSIONS.md](store/PERMISSIONS.md) before installing. The extension can capture sensitive information visible to your browser. Protect the browser profile and any evidence you export.
