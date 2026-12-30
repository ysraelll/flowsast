"""Measures accuracy on the OWASP Benchmark for Python, next to Bandit.

    git clone https://github.com/OWASP-Benchmark/BenchmarkPython.git ../BenchmarkPython
    pip install bandit
    python benchmarks/owasp.py ../BenchmarkPython

Each test file has one known answer: vulnerable to its category or not. A tool
"flags" a file when it reports that category anywhere in it.
"""
import argparse
import csv
import hashlib
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from flowsast.pipeline import scan  # noqa: E402

# Benchmark category -> rules that report it. A category missing from both
# tables is one that neither tool claims to detect.
OUR_RULES = {
    'cmdi': {'CMD001'},
    'codeinj': {'EXEC001'},
    'deserialization': {'DES001'},
    'hash': {'HASH001'},
    'pathtraver': {'PATH001'},
    'sqli': {'SQL001'},
}
# Bandit's "this module was imported" notes (B4xx) are left out: they appear
# whether or not anything unsafe is done, which would only hurt its precision.
BANDIT_RULES = {
    'cmdi': {'B602', 'B603', 'B604', 'B605', 'B606', 'B607', 'B609'},
    'codeinj': {'B102', 'B307'},
    'deserialization': {'B301', 'B302', 'B506'},
    'hash': {'B303', 'B324'},
    'sqli': {'B608'},
    'weakrand': {'B311'},
    'xss': {'B308', 'B701', 'B702', 'B703', 'B704'},
    'xxe': {'B313', 'B314', 'B315', 'B316', 'B317', 'B318', 'B319', 'B320'},
}


SEVERITIES = ['low', 'medium', 'high']


def half_of(name: str) -> str:
    """Path traversal detection was developed on one half and tested on the other."""
    return 'development' if int(hashlib.sha256(name.encode()).hexdigest(), 16) % 2 == 0 else 'held-out'


def load_answers(benchmark: Path) -> dict:
    [answer_file] = benchmark.glob('expectedresults-*.csv')
    with open(answer_file, encoding='utf-8') as f:
        rows = [row for row in csv.reader(f) if row and not row[0].startswith('#')]
    return {name: (category, vulnerable == 'true') for name, category, vulnerable, *_ in rows}


def run_ours(tests: Path, severities) -> dict:
    result = scan(str(tests))
    if result.not_analyzed:
        sys.exit(f"Our scanner could not analyze: {result.not_analyzed}")
    return group((f['file'], f['rule_id']) for f in result.findings if f['severity'] in severities)


def run_bandit(tests: Path, severities) -> dict:
    process = subprocess.run([sys.executable, '-m', 'bandit', '-q', '-r', '-f', 'json', str(tests)],
                             capture_output=True, text=True)
    if process.returncode not in (0, 1):
        sys.exit(f"Bandit failed (is it installed?):\n{process.stderr}")
    report = json.loads(process.stdout)
    if report['errors']:
        sys.exit(f"Bandit could not analyze: {report['errors']}")
    return group((r['filename'], r['test_id']) for r in report['results']
                 if r['issue_severity'].lower() in severities)


def group(pairs) -> dict:
    found = {}
    for path, rule in pairs:
        found.setdefault(Path(path).stem, set()).add(rule)
    return found


def score(answers: dict, found: dict, rules: dict, categories) -> dict:
    counts = dict(tp=0, fp=0, fn=0, tn=0)
    for name, (category, vulnerable) in answers.items():
        if category in categories:
            flagged = bool(found.get(name, set()) & rules.get(category, set()))
            counts[('tp' if flagged else 'fn') if vulnerable else ('fp' if flagged else 'tn')] += 1
    return counts


def percent(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}%" if whole else "-"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('benchmark', type=Path, help='path to the BenchmarkPython checkout')
    parser.add_argument('--list', metavar='CATEGORY', help='list our wrong answers in one category')
    parser.add_argument('--half', choices=('development', 'held-out'), help='only use this half of the test files')
    parser.add_argument('--min-severity', choices=SEVERITIES, default='low',
                        help='ignore findings of both tools below this severity (default: low)')
    args = parser.parse_args()
    severities = SEVERITIES[SEVERITIES.index(args.min_severity):]

    tests = args.benchmark / 'testcode'
    answers = load_answers(args.benchmark)
    if args.half:
        answers = {name: answer for name, answer in answers.items() if half_of(name) == args.half}
    if args.list:
        ours = run_ours(tests, severities)
        for name, (category, vulnerable) in sorted(answers.items()):
            flagged = bool(ours.get(name, set()) & OUR_RULES.get(category, set()))
            if category == args.list and flagged != vulnerable:
                print(name, 'missed' if vulnerable else 'false alarm')
        return

    # Bandit is a separate process, so both scans can run at the same time
    with ThreadPoolExecutor() as pool:
        bandit_scan = pool.submit(run_bandit, tests, severities)
        ours = run_ours(tests, severities)
        bandit = bandit_scan.result()
    everything = sorted({category for category, _ in answers.values()})
    shared = sorted(OUR_RULES.keys() & BANDIT_RULES.keys())
    rows = [(c, {c}) for c in everything] + [('SHARED CATEGORIES', set(shared)), ('ALL CATEGORIES', set(everything))]

    print("| Category | Tool | Found | Missed | False alarms | Precision | Recall |")
    print("|---|---|---|---|---|---|---|")
    for label, categories in rows:
        for tool, found, rules in (('ours', ours, OUR_RULES), ('Bandit', bandit, BANDIT_RULES)):
            if not categories & rules.keys():
                print(f"| {label} | {tool} | not covered | | | | |")
                continue
            c = score(answers, found, rules, categories)
            print(f"| {label} | {tool} | {c['tp']} | {c['fn']} | {c['fp']} | "
                  f"{percent(c['tp'], c['tp'] + c['fp'])} | {percent(c['tp'], c['tp'] + c['fn'])} |")


if __name__ == '__main__':
    main()
