# Tsong monitor design

A design draft for the Tsong monitor, the read-only console that follows the hub draft in `../hub`. Each page takes its content from the hub's Metro panes and its style from Web Awesome 3 components and the Dzong Design tokens in `dzong-wa.css`. Like the hub, these files are the source of a design canvas and render only there: they load its `support.js`, a Web Awesome bundle and icons and fonts uploaded to it.

## Files

- `WaPage.dc.html`: the shell, with the header, the menu and the content for the current page.
- `Wa*.dc.html`: one board per page. The board for the status health page is `WaStatus.dc.html`, and `WaConfig.dc.html` is the revisions page.
- `DzToolbar.dc.html` and `DzFilter.dc.html`: shared components, the toolbar of toggles and the filter drawer.
- `dzong-wa.css`: every token and class the boards use. Boards carry no inline styles.
- `canvas.json`: the canvas layout. It also places the hub's Metro boards, which are not in this folder.

## Menu

home, alerts, pinned (explain), activity (watch, routes, callers), config (trust, keys, routes, explain, revisions), status (health, objectives and signals), help.

Keys, routes config, explain, revisions and help are still placeholders.
