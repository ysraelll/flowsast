"""Command line interface. Exit codes: 0 = passed, 1 = findings, 2 = incomplete scan or error."""
import argparse
import os
import sys

from flowsast import __version__
from flowsast.core.output import FORMATS, to_markdown, to_text
from flowsast.core.rules import SEVERITIES
from flowsast.pipeline import scan


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="flowsast",
        description="Finds security problems in Python code without running it.",
        epilog="Exit codes: 0 = passed, 1 = findings at or above --fail-on, "
               "2 = error, or some files could not be analyzed.")
    parser.add_argument("path", help="Python file or directory to scan")
    parser.add_argument("-f", "--format", choices=FORMATS, default="text", help="output format (default: text)")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the output to FILE instead of the screen")
    parser.add_argument("--report", metavar="FILE", help="also write a Markdown report to FILE")
    parser.add_argument("--fail-on", choices=(*SEVERITIES, "never"), default="medium",
                        help="lowest severity that makes the exit code 1 (default: medium)")
    parser.add_argument("--exclude", action="append", default=[], metavar="PATTERN",
                        help="file or directory to skip, such as tests or '*_pb2.py'; can be repeated")
    parser.add_argument("--ai", action="store_true", help="add explanations from a language model (needs Ollama)")
    parser.add_argument("--model", default="gemma4", help="Ollama model used by --ai (default: gemma4)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser.parse_args(argv)


def log(message: str):
    """Status messages go to stderr, so that JSON and SARIF output stays valid."""
    print(message, file=sys.stderr)


def add_explanations(result, model: str):
    from flowsast.llm.reporter import LLMReporter, LLMUnavailable

    if model.endswith("cloud"):
        log(f"[!] '{model}' is a cloud model: parts of the scanned code will leave this computer.")
    try:
        reporter = LLMReporter(model)
    except LLMUnavailable as e:
        log(f"[!] No AI explanations: {e}")
        return
    for path, findings in result.findings_by_file().items():
        log(f"[*] Explaining {ascii(path)}...")
        try:
            result.explanations[path] = reporter.explain(result.sources[path], findings)
        except Exception as e:
            log(f"[!] No AI explanation for {ascii(path)}: {e}")
            return


def exit_code(result, fail_on: str) -> int:
    if fail_on != "never":
        failing = SEVERITIES[SEVERITIES.index(fail_on):]
        if any(f['severity'] in failing for f in result.findings):
            return 1
    # A file that was not analyzed must not pass as a clean one
    return 2 if result.not_analyzed else 0


def main(argv=None) -> int:
    args = parse_args(argv)
    if not os.path.exists(args.path):
        log(f"Error: {args.path} does not exist.")
        return 2

    result = scan(args.path, args.exclude)
    if not result.files_scanned and not result.not_analyzed:
        log(f"Error: no Python files found in {args.path}.")
        return 2

    if args.ai and result.findings:
        add_explanations(result, args.model)

    try:
        if args.report:
            write(args.report, to_markdown(result))
        if args.output:
            write(args.output, FORMATS[args.format](result))
        elif args.format == "text":
            print(to_text(result, color=sys.stdout.isatty() and "NO_COLOR" not in os.environ), end="")
        else:
            print(FORMATS[args.format](result), end="")
    except OSError as e:
        log(f"Error: could not write the output: {e}")
        return 2
    return exit_code(result, args.fail_on)


def write(path: str, content: str):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    log(f"[+] Saved {path}")


if __name__ == "__main__":
    sys.exit(main())
