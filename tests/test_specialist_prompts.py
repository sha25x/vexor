"""File-lint: every specialist prompt exists, is non-empty, has required sections."""
import os
import unittest

_PROMPT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                           "vexor-prompts", "vuln")

# All prompt files that must exist (existing + new)
_REQUIRED_PROMPTS = {
    "idor.md", "injection.md", "ssrf.md", "authz.md", "authn.md",
    "business-logic.md", "mass-assignment.md", "file-attacks.md",
    "common-prompt.md",
    # New in Phase 2b:
    "jwt.md", "graphql.md", "race-condition.md",
}


class TestPromptFilesExist(unittest.TestCase):
    def test_all_prompts_exist_and_nonempty(self):
        for fname in _REQUIRED_PROMPTS:
            path = os.path.join(_PROMPT_DIR, fname)
            assert os.path.exists(path), f"Missing prompt file: {fname}"
            size = os.path.getsize(path)
            assert size > 100, f"Prompt file too small ({size} bytes): {fname}"

    def test_specialist_prompts_have_proof_section(self):
        for fname in _REQUIRED_PROMPTS:
            if fname == "common-prompt.md":
                continue
            path = os.path.join(_PROMPT_DIR, fname)
            content = open(path, encoding="utf-8").read().lower()
            has_proof = "proof" in content or "confirm" in content or "verification" in content or "vulnerab" in content
            assert has_proof, f"No proof/confirmation section in {fname}"


if __name__ == "__main__":
    unittest.main()
