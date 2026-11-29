# Blindspot for Chrome privacy notice

Blindspot scans only when you click the extension on the current tab or paste text into its popup.

## Data the extension reads

For a user-initiated page scan, Blindspot reads the text of that tab: the visible text (up to 400,000 characters), text hidden by styling, HTML comments, metadata and structured data, descriptive attributes (`alt`, `title`, `aria-label`, `aria-description`, `placeholder`, long `data-` values), text box contents and hidden form fields, template and noscript blocks, open shadow DOM, text inserted by CSS, and frames from the same site. Hidden content is capped at 3,000 pieces and 300,000 characters. It does not read password fields or other single-line inputs you type into, frames from other sites, cookies, storage or network traffic. Paste scans read only the text entered in the popup.

## Data handling

All detection runs locally in the browser against rules packaged with the extension. Blindspot does not transmit page content, findings, URLs, or usage data. It has no telemetry, analytics, advertising, remote API, account, or cloud storage. Scan results exist only in the popup's memory and are discarded when the popup closes. The extension does not change page content. When you press a "Show on page" button it draws a temporary red outline around one element and removes it after a few seconds. "Copy report" places the findings on your clipboard and nowhere else.

## Permissions

- `activeTab`: temporary access to the tab where the user invoked Blindspot.
- `scripting`: injects the local extraction script into that tab after the user invokes Blindspot.

Blindspot requests no host permissions and installs no persistent content script.

## Limitations

Blindspot is deterministic static analysis. It can miss novel, obfuscated, contextual, or dynamically loaded attacks and can report benign text. In the project's own tests it flags a little over half of attack wordings it has not seen before (see docs/ACCURACY.md). A clean result is not a guarantee of safety. Browser-protected pages such as `chrome://` pages, the Chrome Web Store, and some PDF/viewer or restricted frames cannot be scanned; Blindspot reports that limitation without attempting a fallback upload.
