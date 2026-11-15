# SHILD AI — Workspace Rules & Automated Git Workflow

## 1. Scope & Project Context
- **Workspace Directory:** `/Users/rishavranjan/Desktop/shild-ai`
- **Remote Repository:** `https://github.com/rishavgiri1106-dotcom/Shild-AI.git`
- **Primary Branch:** `main`
- **Do Not Touch:** Never read, touch, or modify any external backup folders.
- **Preserve Functionality:** Maintain all completed Phase 1 features:
  - Cyber Command Center layout & threat gauges
  - Gemma 4 structured scam deconstruction (`gemma-4-26b-a4b-it`)
  - Channel switching with input/result reset
  - DOM sanitization & zero remote link execution
  - Security headers and error recovery flows

## 2. Testing & Verification Integrity
- **Executed Tests Only:** Never claim tests passed unless they were actually executed in the terminal during the current turn and returned exit code 0.
- If a test fails or produces unexpected output, stop immediately, resolve the issue or report the failure to the user. Never commit broken or unverified code.

## 3. Mandatory Explicit Approval Gates
You MUST request explicit user approval before committing or pushing if the task touches:
- API key acquisition, storage, retrieval, or validation logic
- Authentication, authorization, or identity handling
- Security-sensitive logic (e.g. sanitization, header policies, prompt guardrails)
- Configuration files (`.env.example`, `requirements.txt`, environment loaders)

## 4. Branch & Remote Safety Conditions
Auto-commit and auto-push are permitted ONLY when:
- The active branch is strictly `main`.
- The local branch is up to date with `origin/main` (no unexpected remote commits, not behind).
- The working tree contains only safe, intended changes for the current task.

**STOP AND ASK THE USER IF:**
- The active branch is anything other than `main`.
- The remote repository contains newer commits not present locally.
- A merge conflict, network failure, or authentication issue arises.
- Git suggests discarding, cleaning, or resetting any uncommitted user work.

## 5. Post-Task Git Automation Workflow
After successfully completing any approved, non-sensitive feature, fix, or improvement:

1. **Verify Implementation:**
   - Execute syntax compilation (`py_compile`) and relevant automated tests.
   - Verify zero regressions.

2. **Diff & Safety Inspection:**
   - Run `git status` and `git diff` to review all modified lines.
   - Confirm no unintended files or whitespace noise are included.

3. **Strict Secret & Exclusion Verification (MANDATORY):**
   - NEVER stage or commit:
     - `.env` or any credential files
     - Real API keys, tokens, or passwords (scan diff before staging)
     - `venv/` or `.venv/`
     - Python bytecode (`__pycache__/`, `*.pyc`)
     - Database files (`*.sqlite3`, `*.db`)
     - Temporary files, debug dumps, or logs (`*.log`)

4. **Stage Specific Files:**
   - Stage only the verified, relevant source files by path (do not use blind `git add .`).

5. **Conventional Commit Message:**
   - Format commit messages cleanly using Conventional Commits:
     - `feat: <description>` (new capability or feature)
     - `fix: <description>` (bug fix or reliability improvement)
     - `docs: <description>` (documentation updates)
     - `refactor: <description>` (internal code cleanup)
     - `test: <description>` (test suite additions/modifications)
   - Do not create empty commits (`--allow-empty` is prohibited).

6. **Push to GitHub:**
   - Push to `origin main` using the authenticated Git CLI.
   - NEVER use `git push --force` or `--force-with-lease`.
   - Never overwrite remote history.

7. **Verify & Report:**
   - Confirm that the push exited with code 0 and updated `origin/main`.
   - Provide a post-push summary reporting:
     - Conventional commit message
     - Short and full commit hashes
     - Exact files changed
     - Tests executed and verified results
     - GitHub commit URL (`https://github.com/rishavgiri1106-dotcom/Shild-AI/commit/<hash>`)
