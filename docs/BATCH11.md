# Integration candidate • 19 December 2026

Release remains on hold. Base is the open v1.8 PR 5 head ab6c74546db1a3f7047425ceddb0ad86de4d1044 against master b556ab7312b95f60c7dfd0f0394ededb5b05486c. Reversing the PR5-to-RC2 patch from RC2 reproduced the recorded tree 166090e0261af94886b52263f3adfb5e002807cb. The Batch 10 source tree was 4c65699451541655e5b3466e2529777d494efe9b. Local reconstruction has synthetic ancestry. Never push that history.

## Review before publishing

Use the supplied integrate.py in an actual clone. It verifies the original tree, patch digest and target tree, then stages files on a new local worktree. Review staged changes, especially workflows and binary SDK. The original PR and master stay intact. No private HTTP classifier bundle, credentials, pilot logs or APK should enter the patch.

The three workflows now also target pushes to feature/batch11-integration. Studio checks the committed web bundle and independently validates a short synthetic capture and restore. A short pilot cannot qualify for day-long acceptance. Report validation rejects impossible counters, repeated observation clocks, boolean and nonfinite restore times.

## Remaining gates

Require a single uninterrupted pilot with 1,441 observations over at least 86,400 seconds, validated restore, clean Windows and hosted Linux runs, Docker persistence, private strict classifier tests and review on the same candidate. Follow docs/BATCH8.md. Keep private models outside public CI. See the accompanying local verification receipt for scope. No deployment or merge.
