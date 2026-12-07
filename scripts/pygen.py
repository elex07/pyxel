import os
import sys
from google import genai

if len(sys.argv) < 3:
    print("Usage: pygen.py <output_path> <prompt>", file=sys.stderr)
    sys.exit(1)

output_path = sys.argv[1].strip()
task_prompt = sys.argv[2].strip()

client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])

system_prompt = f"""Write a complete, production-ready Python 3 script for a DevOps / SRE / Linux SysAdmin engineer.

Task: {task_prompt}
Target file path: {output_path}

Requirements:
- Output ONLY raw Python code. Do NOT wrap in ```python or ``` markdown fences, and do NOT include explanations outside code comments.
- Include a concise module docstring at the top explaining purpose and usage.
- Use standard library modules (argparse, subprocess, os, sys, json, logging, pathlib, urllib.request, socket, shutil, datetime) or standard cloud/ops libraries (boto3, requests, psutil, pyyaml) where appropriate.
- Support CLI arguments via argparse with sensible defaults and --help text.
- Include proper error handling, timeouts, and clear exit codes (0 on success, non-zero on failure).
"""

response = client.models.generate_content(
    model="gemini-3.5-flash-lite",
    contents=system_prompt,
)

code = (response.text or "").strip()
if code.startswith("```"):
    lines = code.splitlines()
    if lines[0].startswith("```"):
        lines = lines[1:]
    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]
    code = "\n".join(lines).strip()

if not code:
    print("Error: Empty response from Gemini.", file=sys.stderr)
    sys.exit(1)

parent_dir = os.path.dirname(output_path)
if parent_dir:
    os.makedirs(parent_dir, exist_ok=True)

with open(output_path, "w", encoding="utf-8") as f:
    f.write(code + "\n")

print(f"Generated {output_path}")
