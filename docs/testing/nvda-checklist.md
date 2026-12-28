# NVDA screen-reader checklist — GUI (AC-GUI-002, manual)

> Run once per release (angular-gui.md §5) on the R1 core screens (PD-126). NVDA (latest) + Chrome or Firefox on Windows, browse mode unless a step says "focus mode". Record each run in the table at the end; a step fails when NVDA says something missing, wrong or misleading, or when it cannot be done without the mouse.
> Useful keys: `H` / `Shift+H` next/previous heading, `D` landmark, `Tab` focus, `F` form field, `T` table, `Ctrl+Alt+arrows` table cells, `NVDA+Space` browse/focus mode, `NVDA+F7` elements list.

| # | Screen | Step | Expected |
|---|---|---|---|
| 1 | S01 login | Open `/ui/login` | Page title "Sign in · Rustegon" (or similar) announced; one `h1` |
| 2 | S01 login | `Tab` through the form | "User name, edit", "Password, edit, protected", "Sign in, button" — labels, not placeholders |
| 3 | S01 login | Submit a wrong password | The error is announced automatically (live region) without moving by hand |
| 4 | Shell | Sign in; first `Tab` | "Skip to main content, link"; `Enter` moves to the main region |
| 5 | Shell | `D` through landmarks | banner, navigation "Main", main — each announced once |
| 6 | Shell | Side nav links | Each link announced by name; the current page announced as current |
| 7 | Shell | User menu and theme menu | Opens with `Enter`/`Space`; items announced as menu items; `Esc` closes and returns focus to the button |
| 8 | S03 dashboard | `H` through the page | Headings in order; server info and readiness values read with their labels |
| 9 | S05/S06 data | Databases and collections grids | `T` reaches the table; column headers announced with each cell; row action buttons have names (not just icons) |
| 10 | S05 dialog | Open "Create database", then `Esc` | Dialog announced with its title; focus inside; `Esc` closes and focus returns to the opener |
| 11 | S07 documents | Open `shop` / `orders` | Document list with headers; pagination buttons named; page size select announced with its value |
| 12 | S08 editor | Open document 1 | Editor region named; Save/Cancel buttons named; a validation or conflict error is announced |
| 13 | S09 query | Choose database, type `FROM orders`, `Ctrl+Enter` | Database combobox announced with its value; status "3 rows in … ms" announced; results grid reachable with `T` |
| 14 | S09 query | Run `FROM orders WHERE` | Syntax error announced; "Go to line 1, column …" button named |
| 15 | S11 indexes | Create an index on `orders.status` | Form fields labelled; the result (created / building / ready) announced |
| 16 | S14 users | Create a user | Required fields and errors announced; the generated password action announced; the new row appears in the grid |
| 17 | S14 users | Delete the new user | Confirmation dialog explains what is typed; delete for self is announced as unavailable (disabled), not silently missing |
| 18 | S16 API keys | Create a key | The secret "shown once" warning and the copy button are announced |
| 19 | S22/S23 backup | Open backups and restore | Tables and the generated restore command are readable; copy buttons named |
| 20 | S17 settings | Edit a setting | Current → new → default read with labels; secret values announced as hidden |
| 21 | Any | Switch to Italian (login page language) | Content and `lang` change: NVDA switches voice/language if available |
| 22 | Any | Sign out | Return to login announced; no stale content read |

## Runs

| Date | Release / commit | NVDA / browser | Result | Failures (step: what was heard) | By |
|---|---|---|---|---|---|
| 2026-11-13 | M12 core exit, `main` `26f5aa5` (release binaries with the embedded GUI) | NVDA + desktop browser of the owner (versions not recorded) | **22/22 OK** | — | owner, guided by the coordinator |
