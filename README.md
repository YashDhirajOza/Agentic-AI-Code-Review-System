# AI code review for Python: AST, Bandit and Gemini

<p align="center"><img src="docs/demo.webp" alt="The reviewers running over a deliberately insecure file and listing its critical findings" width="100%"></p>

Point it at a Python project. Three very different reviewers go through the code, and an issue counts for more when they agree.

| Reviewer | Personality | Good at |
|---|---|---|
| **The parser** (Python AST) | Reads structure, never gets bored | `eval`, `pickle`, shell calls, SQL built from strings |
| **The rulebook** ([Bandit](https://bandit.readthedocs.io)) | Has seen every known mistake | Common security slips |
| **The thinker** (Google Gemini) | Asks "but what if...?" | Logic flaws, race conditions, missing permission checks |

## A sample case

The repo includes a deliberately terrible Flask app, `pig_repo/app.py`. The parser alone finds this:

| Line | Code | Finding |
|---:|---|---|
| 12 | `os.system(f"ping -c 1 {host}")` | Command injection, CWE-78 |
| 22 | `return eval(expression)` | Code injection, CWE-95 |
| 24 | `open(filename, 'w')` | Path chosen by the caller, CWE-73 |
| 27 | `pickle.loads(data)` | Unsafe deserialization, CWE-502 |

It rates `open("secret.txt", "w")` on line 35 as minor, because that path is fixed. The point is to follow the data, not to shout at every function call.

## How a review runs

```mermaid
flowchart LR
    A["Your repo"] --> B["Parser"] --> C["Bandit"] --> D["Match findings<br/>agreement raises confidence"] --> E["Trace untrusted input"] --> F["Gemini<br/>told what is already found"] --> G["Issues with line,<br/>severity and CWE"]
```

Gemini goes last on purpose. It sees the earlier findings, so it spends its effort on what the others missed.

## Run it

Use Python 3.13 or older. Python 3.14 removed `ast.Str`, which the parser still uses.

```bash
pip install bandit google-generativeai python-dotenv
echo "GEMINI_API_KEY=your-key" > .env
python main.py path/to/project
```

The command prints how many issues each reviewer found. To see every finding:

```python
from main import run_code_review

state = run_code_review("path/to/project", "your-key")
for i in state.issues:
    print(i.file_path, i.line_number, i.severity, i.cwe_id, i.description)
```

> [!NOTE]
> Files are sent to Google Gemini for the last step. Do not run it on code you may not share.

MIT licensed. Made by [Yash Oza](https://yash-oza.vercel.app). [Project page](https://yash-oza.vercel.app/projects/code-review-agents/). See also its sibling, the [test generation agent](https://github.com/YashDhirajOza/Agentic-AI-Test-Generation-System).
