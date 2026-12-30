# Results on real projects

Measured on 2026-12-29 by scanning eight open-source projects (test folders left out) and reading the code around every finding. Counts are findings of medium severity and above.

| Project | Commit | Files | First scan | After fixes | Bandit 1.9.4 |
|---|---|---|---|---|---|
| microblog | a975ef6 | 34 | 2 | 2 | 3 |
| FlaskBB | be93974 | 152 | 9 | 7 | 21 |
| CTFd | 177ba66 | 234 | 6 | 8 | 7 |
| Redash | 9c5f14b | 200 | 14 | 7 | 39 |
| Lemur | 3a3c2c2 | 254 | 22 | 3 | 22 |
| SearXNG | 66aa12c | 379 | 17 | 17 | 19 |
| **Total** | | **1,253** | **70** | **44** | **111** |

Lemur and SearXNG were scanned once with frozen code before anyone looked at them. The other projects were used to improve the scanner.

Bandit's count is not directly comparable: it includes checks this scanner does not have, such as requests without a timeout. Its findings were not reviewed one by one.

## What the 44 findings are

None was confirmed as an exploitable vulnerability. This was a reading of the code around each finding, not an audit of the projects.

| Findings | What they are |
|---|---|
| 20 | SQL built from strings, where the inserted part is a table name, setting or similar value that did not appear to come from a visitor |
| 7 | MD5 or SHA-1 used for cache keys, file names and similar, not for security |
| 7 | Code or commands run on purpose: configuration files, developer tools, a scripting feature |
| 3 | `pickle` reading the application's own stored data |
| 3 | Debug mode in local development servers |
| 2 | Hardcoded values: a demo password and a fallback API key |
| 2 | Wrong: a file built in memory was mistaken for a path chosen by the visitor |

## Severity

Severity was later changed to depend on where the input comes from: high only if it is known to come from a web request, medium if the origin is unknown. The findings stayed the same, but in the six real projects the number rated high fell from 34 to 4. Those 4 are the two hardcoded values and the two wrong findings above.

In Vulnerable-Flask-App, 6 of the 8 findings are high. VAmPI shows the cost: its real SQL injection is only medium, because the web address is connected to the code in a YAML file, which the scanner does not read. Medium findings therefore still fail a scan by default and should be read.

## Following data between files

Later still, the scanner learned to follow data from one file to another. In the six projects above this removed the two wrong CTFd findings, leaving 42 findings, 2 of them high (the hardcoded values).

Three projects not used before were then scanned once with frozen code:

| Project | Commit | Files | Result |
|---|---|---|---|
| DVPWA (vulnerable on purpose) | 4a8f4a4 | 21 | Its SQL injection, spread over two files, rose from medium to high |
| PyGoat (vulnerable on purpose) | 2aa4cc1 | 116 | 62 findings, one of them new and wrong |
| Indico | e985d86 | 1,161 | 56 findings, 6 of them new. All 6 were wrong, one rated high |

The Indico mistakes came from mixing what different callers pass to a shared function. After fixing that, the 6 are gone (50 findings remain, 1 high: a password in a test fixture) and the other results did not change. As that fix was made after seeing the results, a new blind test would be needed to confirm it. Apart from the new ones, the PyGoat and Indico findings were not reviewed one by one.

## Deliberately vulnerable apps

- **Vulnerable-Flask-App** (b6a4f97): 4 findings at first, 8 after adding template injection and unchecked JWT signatures. Still missed: a signing key containing a space, the weak key `'secret'`, and unsafe XML handling inside a library.
- **VAmPI** (9d79f9d): finds the SQL injection and, after a fix, debug mode. Still missed: the weak key `'random'`. One false alarm: `'Password': 'Updated.'` in a message.

Only problems visible in the code patterns were considered. Missing permission checks, which both apps contain, are outside what this scanner looks for.

## Flaws this uncovered

- Variables with the same name in different functions were mixed up (8 false SQL alarms).
- SQLAlchemy's `bindparams()` was treated as building SQL text (18 false alarms).
- `request.args.get(..., type=int)` was not recognized as a number.
- Example keys in documentation text were reported.
