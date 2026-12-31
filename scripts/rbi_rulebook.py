"""Print the clause index used by the local RBI decision engine."""

from pathlib import Path
import json

ROOT = Path(__file__).resolve().parents[1]
RULES = [
    ("K", "Bank classifies the complaint and establishes customer liability."),
    ("L", "Bank negligence or deficiency. The zero-liability provision applies."),
    (
        "M",
        "Unauthorised third-party breach. Measure the reporting delay from the transaction occurrence.",
    ),
    (
        "N",
        "Established customer negligence. Review the liability until reporting and any applicable compensation.",
    ),
    (
        "Q",
        "Bank response clock starts on receipt of the complaint. Distinguish domestic and cross-border cases.",
    ),
    (
        "T(1)",
        "Bona-fide loss under N. Check gross and net loss, customer type, lifetime claim and both reporting channels.",
    ),
    (
        "U",
        "Check the introductory one-year transaction window. Refer ambiguous boundary cases.",
    ),
]


def render():
    sources = json.loads((ROOT / "knowledge/rbi_sources.json").read_text())
    lines = [
        "# RBI rule book",
        "",
        "Use the transaction date and the regulated entity before considering individual clauses. The commercial-bank amendments use the wording “five calendar days from the date of its occurrence” for the third-party breach reporting period. Each entry below links to its own primary text. A page digest identifies the archived copy. A bank determines the facts of a complaint.",
        "",
        "| Bank and applicability | Source | Clause | Application |",
        "|---|---|---|---|",
    ]
    for key, source in sources.items():
        ref = f"[{Path(source['file']).stem}]({source['url']})"
        bank = key.replace("_", " ").capitalize()
        if key == "prior_commercial":
            lines.append(
                f"| Commercial, prior to 1 January 2027 | {ref} | 67–71 | Count home-branch working days after the alert. Establish the cause and account category before applying a liability limit. |"
            )
        else:
            for suffix, use in RULES:
                lines.append(
                    f"| {bank}, from 1 January 2027 | {ref} | {source['prefix']}{suffix} | {use} |"
                )
    lines += [
        "",
        "Dates checked and archived digests are in the [source register](../knowledge/rbi_sources.json). The [assessment engine](../src/fraudcopilot/shield/rbi.py) supplies the relevant clauses and any missing case facts. Earlier rules for other bank types need case-specific review.",
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(render(), end="")
