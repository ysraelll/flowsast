# Accuracy compared with Bandit

Measured on 2026-12-29 with Bandit 1.9.4 on the [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython) 0.1 (commit `f129148`): 1,230 small web pages, 452 of them vulnerable, with an official answer key.

- **Precision:** of the files a tool flagged, how many are really vulnerable.
- **Recall:** of the vulnerable files, how many the tool flagged.

"Shared categories" are the five that both tools check. A category that a tool does not check is left out of the tables, but counts as missed under "All categories".

## Path traversal: held-out test

Path traversal detection was written using one half of the test files. The other half was scored once, after the code was frozen: **36 of 36 vulnerable files found, 3 false alarms among 59 safe files** (92% precision). On the development half it was 29 of 29, with 7 false alarms among 44. Bandit has no path traversal rule.

## Medium severity and above

This is what fails a scan by default. Commands and code that data-flow analysis finds harmless are reported as low severity, so they are not counted here. Neither are Bandit's low severity findings.

| Category | Tool | Found | Missed | False alarms | Precision | Recall |
|---|---|---|---|---|---|---|
| cmdi | ours | 13 | 0 | 4 | 76% | 100% |
| cmdi | Bandit | 7 | 6 | 7 | 50% | 54% |
| codeinj | ours | 20 | 0 | 18 | 53% | 100% |
| codeinj | Bandit | 20 | 0 | 33 | 38% | 100% |
| deserialization | ours | 18 | 0 | 4 | 82% | 100% |
| deserialization | Bandit | 18 | 0 | 12 | 60% | 100% |
| hash | ours | 71 | 0 | 0 | 100% | 100% |
| hash | Bandit | 71 | 0 | 0 | 100% | 100% |
| pathtraver | ours | 65 | 0 | 10 | 87% | 100% |
| sqli | ours | 5 | 0 | 0 | 100% | 100% |
| sqli | Bandit | 5 | 0 | 11 | 31% | 100% |
| weakrand | Bandit | 0 | 99 | 0 | - | 0% |
| xss | Bandit | 0 | 31 | 0 | - | 0% |
| xxe | Bandit | 8 | 0 | 20 | 29% | 100% |
| SHARED CATEGORIES | ours | 127 | 0 | 26 | 83% | 100% |
| SHARED CATEGORIES | Bandit | 121 | 6 | 63 | 66% | 95% |
| ALL CATEGORIES | ours | 192 | 260 | 36 | 84% | 42% |
| ALL CATEGORIES | Bandit | 129 | 323 | 83 | 61% | 29% |

## Every severity

| Category | Tool | Found | Missed | False alarms | Precision | Recall |
|---|---|---|---|---|---|---|
| cmdi | ours | 13 | 0 | 7 | 65% | 100% |
| cmdi | Bandit | 13 | 0 | 7 | 65% | 100% |
| codeinj | ours | 20 | 0 | 33 | 38% | 100% |
| codeinj | Bandit | 20 | 0 | 33 | 38% | 100% |
| deserialization | ours | 18 | 0 | 12 | 60% | 100% |
| deserialization | Bandit | 18 | 0 | 12 | 60% | 100% |
| hash | ours | 71 | 0 | 0 | 100% | 100% |
| hash | Bandit | 71 | 0 | 0 | 100% | 100% |
| pathtraver | ours | 65 | 0 | 10 | 87% | 100% |
| sqli | ours | 5 | 0 | 0 | 100% | 100% |
| sqli | Bandit | 5 | 0 | 11 | 31% | 100% |
| weakrand | Bandit | 77 | 22 | 0 | 100% | 78% |
| xss | Bandit | 0 | 31 | 0 | - | 0% |
| xxe | Bandit | 8 | 0 | 20 | 29% | 100% |
| SHARED CATEGORIES | ours | 127 | 0 | 52 | 71% | 100% |
| SHARED CATEGORIES | Bandit | 127 | 0 | 63 | 67% | 100% |
| ALL CATEGORIES | ours | 192 | 260 | 62 | 76% | 42% |
| ALL CATEGORIES | Bandit | 212 | 240 | 83 | 72% | 47% |

## Read these numbers with care

- **Only path traversal had a held-out test.** The other categories were improved while looking at the results. The very first run missed 6 of the 13 command injection files, because the scanner did not follow a command list built in a variable.
- **The held-out files resemble the development files.** They come from the same generator, so expect lower scores on real projects.
- **The severity cut-off changes the comparison.** Bandit rates `subprocess` calls without `shell=True` as low, which is why it misses 6 command injections in the first table. With every severity counted, it finds more vulnerable files overall than this scanner.
- **Bandit covers types this scanner does not:** weak random numbers and unsafe XML parsing.
- **Some categories are tiny:** SQL injection has only 5 vulnerable files.
- Bandit's notes about imported modules (B4xx) are not counted.

## Run it again

```bash
git clone https://github.com/OWASP-Benchmark/BenchmarkPython.git ../BenchmarkPython
pip install bandit
python benchmarks/owasp.py ../BenchmarkPython --min-severity medium
python benchmarks/owasp.py ../BenchmarkPython --half held-out
python benchmarks/owasp.py ../BenchmarkPython --list codeinj   # our wrong answers
```
