import os
import sys
from google import genai

if len(sys.argv) < 3:
    sys.exit(1)

consumed_line = sys.argv[1].strip().rstrip(",")
repo_domain = sys.argv[2].strip()

existing_paths = set()
existing_prompts = set()
lines = []

if os.path.exists("list.txt"):
    with open("list.txt", "r", encoding="utf-8") as f:
        lines = [line.rstrip("\n") for line in f]

    for line in lines:
        cleaned = line.strip().rstrip(",")
        if "|" in cleaned:
            p, desc = cleaned.split("|", 1)
            existing_paths.add(p.strip())
            existing_prompts.add(desc.strip().lower())

for root, _, files in os.walk("."):
    if ".git" in root.split(os.sep):
        continue
    for fn in files:
        rel = os.path.relpath(os.path.join(root, fn), ".")
        existing_paths.add(rel)

client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])

prompt = f"""You are maintaining an automated task queue for a {repo_domain} repository.
Here is an example entry that was just completed:
{consumed_line}

Generate ONE brand-new, practical, real-world task entry in the EXACT same format:
relative/folder/filename.ext|Create <concise description>

Rules:
- Output ONLY that single line. No markdown, no backticks, no quotes, no trailing comma, no explanation.
- The description after '|' MUST start with "Create ".
- Keep the topic strictly focused on realistic {repo_domain} engineering tasks (no toy beginner puzzles).
- Do NOT reuse or closely duplicate any of these existing file paths:
{chr(10).join(sorted(existing_paths)[:150])}
"""

resp = client.models.generate_content(
    model="gemini-3.5-flash-lite",
    contents=prompt,
)

raw = (resp.text or "").strip().splitlines()
if not raw:
    sys.exit(0)

candidate = raw[0].strip().rstrip(",")
if "|" not in candidate:
    sys.exit(0)

new_path, new_prompt = [part.strip() for part in candidate.split("|", 1)]

if not new_path or not new_prompt.startswith("Create "):
    sys.exit(0)
if new_path.startswith("/") or ".." in new_path.split("/"):
    sys.exit(0)
if new_path in existing_paths or os.path.exists(new_path):
    sys.exit(0)
if new_prompt.lower() in existing_prompts:
    sys.exit(0)

# Insert right above trailing comma (or trailing blank lines if present)
insert_idx = len(lines)
while insert_idx > 0 and lines[insert_idx - 1].strip() == "":
    insert_idx -= 1
if insert_idx > 0 and lines[insert_idx - 1].strip() == ",":
    insert_idx -= 1

lines.insert(insert_idx, candidate)

with open("list.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

print(f"Appended next task: {candidate}")
