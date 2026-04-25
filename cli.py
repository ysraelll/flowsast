import argparse
import os
import sys
from main import run_pipeline

def main():
    parser = argparse.ArgumentParser(description="ML-Powered Vulnerability Scanner")
    parser.add_argument("path", help="Path to a Python file or directory to scan")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose output")
    parser.add_argument("--model", type=str, default="gemma4", help="Specify the Ollama model to use (default: gemma4)")

    args = parser.parse_args()

    if not os.path.exists(args.path):
        print(f"Error: Path {args.path} does not exist.")
        sys.exit(1)

    run_pipeline(args.path, model=args.model)

if __name__ == "__main__":
    main()
