# Synthetic approval and verification fixture

This is a local synthetic copy of `vulnerable-project`, labeled `fixture` in the application. It exists only to exercise the SentinelOps scan, approval, and verification workflow. It contains no real credentials and is not a deployable application.

The investigation run starts with the intentionally insecure `src/insecure.js`. After a human approves the proposed internal remediation ticket, the file is changed locally to remove the unsafe dynamic evaluation and fake token. The verification scan then checks that exact fixture copy. Keep this fixture separate from real repository assets and live scan results.
