# CLOCKEDF12 publishing instructions

Manual steps, in order. Nothing here has been done for you: no accounts, no
payments, no submissions.

## Chrome Web Store

1. Register a developer account at
   https://chrome.google.com/webstore/devconsole with your own Google account.
   Google charges a one-time registration fee.
2. In the dashboard, create a new item and upload `clockedf12-chrome.zip`
   from the store folder.
3. Fill the listing from `STORE-LISTING.md`: title, short summary, full
   description, category Developer Tools, language English.
4. Upload the screenshots from `store/screenshots/` (1280 x 800).
5. Upload the store icon: use `icons/icon128.png`.
6. Privacy tab: paste the permission justifications from `PERMISSIONS.md`
   into the matching fields. For the single-purpose statement and data usage
   declarations, use the text at the bottom of `STORE-LISTING.md`.
7. Host the privacy policy text from `PRIVACY.md` at a public URL (a page on
   theosintvault.io is fine) and enter that URL in the privacy policy field.
8. Submit for review. Review typically takes days. Answer any reviewer
   questions with the same permission text; the justifications are written
   from actual behavior.

## Microsoft Edge Add-ons

1. Register at https://partner.microsoft.com/dashboard with your Microsoft
   account. There is no registration fee.
2. Create a new extension submission and upload `clockedf12-edge.zip`.
   The package is the same Manifest V3 build; Edge accepts Chrome MV3
   extensions directly.
3. Fill the listing from `STORE-LISTING.md` (same title, description,
   category, screenshots).
4. Provide the same privacy policy URL from step 7 above.
5. Submit for certification.

## After publication

1. Verify both listing URLs resolve to the actual CLOCKEDF12 page.
2. Paste the Chrome URL into `CLOCKEDF12_STORES.chrome` and the Edge URL
   into `CLOCKEDF12_STORES.edge` in `js/clockedf12-install.js` on the site.
   The icons on clockedf12.html activate automatically, no layout change.
3. Update the availability note on clockedf12.html to remove the "not yet
   published" status line.
4. Deploy the site.

## Known notes for review

- The `debugger` permission draws scrutiny. The justification in
  PERMISSIONS.md is accurate; the extension detaches immediately when a scan
  stops, which the reviewer can confirm in `background.js`.
- Edge review sometimes flags broad host permissions. The host permission
  justification covers this: no activation without a user-started scan.
