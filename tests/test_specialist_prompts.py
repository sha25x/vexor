"""File-lint: every specialist prompt exists, is non-empty, has required sections."""
import os
import unittest

_PROMPT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                           "vexor-prompts", "vuln")

# All prompt files that must exist (existing + new)
_REQUIRED_PROMPTS = {
    "idor.txt", "injection.txt", "ssrf.txt", "authz.txt", "authn.txt",
    "business-logic.txt", "mass-assignment.txt", "file-attacks.txt",
    "common-prompt.txt",
    # New in Phase 2b:
    "jwt.txt", "graphql.txt", "race-condition.txt",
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
            if fname == "common-prompt.txt":
                continue
            path = os.path.join(_PROMPT_DIR, fname)
            content = open(path, encoding="utf-8").read().lower()
            has_proof = "proof" in content or "confirm" in content or "verification" in content or "vulnerab" in content
            assert has_proof, f"No proof/confirmation section in {fname}"


if __name__ == "__main__":
    unittest.main()
