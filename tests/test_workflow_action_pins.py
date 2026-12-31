import re
from pathlib import Path


WORKFLOW_DIRECTORY = Path(__file__).resolve().parents[1] / ".github" / "workflows"
USES_LINE = re.compile(r"^[ \t]*(?:-[ \t]*)?uses:[ \t]*([^\s#]+)", re.MULTILINE)
FULL_COMMIT_SHA = re.compile(r"^[^@]+@[0-9a-f]{40}$")


def test_external_workflow_actions_are_pinned_to_full_commit_shas():
    workflows = sorted(
        (*WORKFLOW_DIRECTORY.glob("*.yml"), *WORKFLOW_DIRECTORY.glob("*.yaml"))
    )
    assert workflows, "No GitHub Actions workflow files were found"

    violations = []
    for workflow in workflows:
        for line_number, line in enumerate(
            workflow.read_text(encoding="utf-8").splitlines(),
            start=1,
        ):
            match = re.match(r"^[ \t]*(?:-[ \t]*)?uses:[ \t]*([^\s#]+)", line)
            if match is None:
                continue
            reference = match.group(1)
            if reference.startswith("./"):
                continue
            if FULL_COMMIT_SHA.fullmatch(reference) is None:
                violations.append(f"{workflow.name}:{line_number}: {reference}")

    assert not violations, (
        "External GitHub Actions must be pinned to immutable 40-character commit SHAs:\n"
        + "\n".join(violations)
    )
