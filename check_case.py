"""Check that the evidence in the newest case has not been changed.

Give the fingerprint you noted when run.py finished to also catch removed entries:
python check_case.py FINGERPRINT
"""

import sys
from pathlib import Path

from desk.evidence import Case


def main():
    folders = sorted((Path(__file__).parent / "cases").glob("*"))
    if not folders:
        sys.exit("No cases yet. Run run.py first.")
    problems = Case(folders[-1]).problems(sys.argv[1] if len(sys.argv) > 1 else None)
    print(f"{folders[-1].name}: {'no problems' if not problems else ''}")
    for problem in problems:
        print(f"  {problem}")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
