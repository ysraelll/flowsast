"""Turns a scan result into terminal text, JSON, SARIF or a Markdown report."""
import json
import os
import re
from collections import Counter
from pathlib import Path
from urllib.parse import quote

from ai_sast import __version__
from ai_sast.core.rules import RULES, SEVERITIES

COLORS = {'high': '\033[31m', 'medium': '\033[33m', 'low': '\033[36m'}
RESET = '\033[0m'
SARIF_LEVELS = {'high': 'error', 'medium': 'warning', 'low': 'note'}
SARIF_SCORES = {'high': '8.0', 'medium': '5.5', 'low': '3.0'}


def clean(text) -> str:
    """Drops control characters, so scanned files cannot tamper with the terminal."""
    return ''.join(c if c.isprintable() else '?' for c in str(text))


def input_source(finding) -> str:
    """Says which web request the input comes from, or may come from."""
    source = finding['input_from']
    certainty = "from" if finding['from_request'] else "possibly from"
    if not source:
        return f"{certainty} a web request" if finding['from_request'] else ""
    place = f"line {source['line']}" if source['file'] == finding['file'] else f"{source['file']}:{source['line']}"
    return f"{certainty} a web request ({place})"


def count_severities(result) -> dict:
    counts = Counter(f['severity'] for f in result.findings)
    return {severity: counts[severity] for severity in reversed(SEVERITIES)}


def summary_line(result) -> str:
    counts = ', '.join(f"{n} {severity}" for severity, n in count_severities(result).items())
    return f"{len(result.findings)} finding(s) in {result.files_scanned} file(s) analyzed: {counts}"


def to_text(result, color: bool = False) -> str:
    lines = []
    for path, findings in result.findings_by_file().items():
        lines.append(f"{clean(path)}  (risk score {result.risk_scores[path]:.2f})")
        for f in findings:
            label = f['severity'].upper().ljust(6)
            if color:
                label = f"{COLORS[f['severity']]}{label}{RESET}"
            function = f" in {f['function']}()" if f['function'] else ""
            origin = f", input {input_source(f)}" if input_source(f) else ""
            lines += [
                f"  {label} line {f['line']}: {f['risk']}{clean(function)}{clean(origin)}  [{f['rule_id']}, CWE-{f['cwe']}]",
                f"         {clean(f['code'])}",
                f"         Fix: {f['fix']}",
            ]
        if path in result.explanations:
            lines.append("  AI explanation (may contain mistakes):")
            lines += [f"    {clean(line)}" for line in result.explanations[path].splitlines()]
        lines.append("")

    lines.append(summary_line(result))
    if result.suppressed:
        lines.append(f"{len(result.suppressed)} finding(s) hidden by '# sast: ignore' comments:")
        lines += [f"  - {clean(f['file'])}:{f['line']} {f['rule_id']}" for f in result.suppressed]
    if result.excluded:
        lines.append(f"{len(result.excluded)} excluded path(s): {clean(', '.join(result.excluded[:5]))}"
                     + (", ..." if len(result.excluded) > 5 else ""))
    if result.not_analyzed:
        lines.append(f"WARNING: {len(result.not_analyzed)} file(s) could not be analyzed:")
        lines += [f"  - {clean(path)}: {clean(reason)}" for path, reason in result.not_analyzed]
    return '\n'.join(lines) + '\n'


def to_json(result) -> str:
    return json.dumps({
        'summary': {
            'files_analyzed': result.files_scanned,
            'findings': len(result.findings),
            'by_severity': count_severities(result),
        },
        'risk_scores': result.risk_scores,
        'findings': result.findings,
        'suppressed': result.suppressed,
        'excluded': result.excluded,
        'not_analyzed': [{'file': path, 'reason': reason} for path, reason in result.not_analyzed],
        'ai_explanations': result.explanations,
    }, indent=2) + '\n'


def _uri(path: str) -> str:
    """Paths are relative to the working directory, as GitHub code scanning expects."""
    absolute = Path(os.path.abspath(path))
    try:
        return quote(os.fsencode(absolute.relative_to(Path.cwd()).as_posix()))
    except ValueError:
        return absolute.as_uri()


def to_sarif(result) -> str:
    def location(path, region=None):
        physical = {'artifactLocation': {'uri': _uri(path)}}
        if region:
            physical['region'] = region
        return [{'physicalLocation': physical}]

    def entry(finding, suppressed):
        origin = ' with input from a web request' if finding['from_request'] else ''
        item = {
            'ruleId': finding['rule_id'],
            'level': SARIF_LEVELS[finding['severity']],
            'message': {'text': f"{finding['risk']}{origin}. {finding['fix']}"},
            'locations': location(finding['file'],
                                  {'startLine': finding['line'], 'startColumn': finding['column']}),
        }
        if finding['input_from']:
            source = finding['input_from']
            item['relatedLocations'] = location(source['file'], {'startLine': source['line']})
            item['relatedLocations'][0]['message'] = {'text': 'User input enters here'}
        if suppressed:
            item['suppressions'] = [{'kind': 'inSource'}]
        return item

    return json.dumps({
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
        'version': '2.1.0',
        'runs': [{
            'tool': {'driver': {
                'name': 'AI Vulnerability Scanner',
                'version': __version__,
                'rules': [{
                    'id': rule.id,
                    'shortDescription': {'text': rule.risk},
                    'help': {'text': rule.fix},
                    'helpUri': rule.cwe_url,
                    'defaultConfiguration': {'level': SARIF_LEVELS[rule.severity]},
                    'properties': {
                        'security-severity': SARIF_SCORES[rule.severity],
                        'tags': ['security', f'external/cwe/cwe-{rule.cwe:03d}'],
                    },
                } for rule in RULES.values()],
            }},
            'invocations': [{
                'executionSuccessful': True,
                'toolExecutionNotifications': [
                    {'level': 'warning', 'message': {'text': reason}, 'locations': location(path)}
                    for path, reason in result.not_analyzed
                ],
            }],
            'results': [entry(f, False) for f in result.findings] + [entry(f, True) for f in result.suppressed],
        }],
    }, indent=2) + '\n'


def _code(text) -> str:
    """Inline Markdown code that the text itself cannot break out of."""
    text = clean(text)
    fence = '`' * (max((len(run) for run in re.findall('`+', text)), default=0) + 1)
    return f"{fence} {text} {fence}"


def to_markdown(result) -> str:
    lines = ["# Security Scan Report", "", f"**{summary_line(result)}**", ""]
    for path, findings in result.findings_by_file().items():
        lines += [f"## {_code(path)}", "", f"Risk score: {result.risk_scores[path]:.2f}", ""]
        for f in findings:
            lines += [
                f"### {f['severity'].capitalize()}: {f['risk']} (line {f['line']})",
                "",
                f"- **Code:** {_code(f['code'])}",
                f"- **Rule:** {f['rule_id']}, [CWE-{f['cwe']}]({RULES[f['rule_id']].cwe_url})",
                *([f"- **Input:** {_code(input_source(f))}"] if input_source(f) else []),
                f"- **Fix:** {f['fix']}",
                "",
            ]
        if path in result.explanations:
            lines += ["### AI explanation", "",
                      "*Written by a language model and may contain mistakes. "
                      "The findings above come from fixed rules.*", ""]
            lines += [f"> {clean(line)}" for line in result.explanations[path].splitlines()] + [""]

    if result.suppressed:
        lines += ["## Hidden by ignore comments", ""]
        lines += [f"- {_code(f['file'])} line {f['line']}: {f['risk']}" for f in result.suppressed] + [""]
    if result.not_analyzed:
        lines += ["## Files that could not be analyzed", ""]
        lines += [f"- {_code(path)}: {_code(reason)}" for path, reason in result.not_analyzed] + [""]
    if result.excluded:
        lines += ["## Excluded from the scan", ""] + [f"- {_code(path)}" for path in result.excluded] + [""]
    return '\n'.join(lines)


FORMATS = {'text': to_text, 'json': to_json, 'sarif': to_sarif, 'markdown': to_markdown}
