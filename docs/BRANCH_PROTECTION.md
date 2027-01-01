# Suggested protections for main

These are recommendations for maintainers. They do not describe or change the repository's live rules.

Use a pull request for integration. Select status checks from a recent pull request for the target branch, using the check names reported by GitHub. A workflow displayed only on a push may leave a pull request waiting indefinitely.

| Workflow | Checks to review |
| --- | --- |
| [CI](../.github/workflows/ci.yml) | Ubuntu and Windows tests for Python 3.10, 3.11, 3.12 and 3.13, quality and security checks, coverage and the Windows packaged executable |
| [Smoke CLI](../.github/workflows/smoke-cli.yml) | The smoke job runs a packaging dry run and verification against the tracked synthetic cases. |
| [Development portable builds](../.github/workflows/development-portable.yml) | Inspect desktop and native build results separately. This workflow is scoped to selected development pushes and manual runs. |

Confirm that required checks run on pull requests before enforcing them. Review [publication triggers](RELEASE_ARTIFACT_POLICY.md#maintainer-workflow) separately when integrating release metadata.
