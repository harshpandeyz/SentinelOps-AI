# Synthetic Prompt 3 lifecycle fixture

This isolated fixture contains a deliberately insecure eval call. The Playwright lifecycle test changes only this fixture after a human approval action, then verifies it with a real Semgrep scan. It is not application or customer code.
