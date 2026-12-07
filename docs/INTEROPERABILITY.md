# Companion interoperability

AssertDeploy verifies declared filesystem state against an independently trusted contract. AssertReason generates reproducible reasoning challenges and produces reports; its verifier checks structural/answer-scoring consistency, not authenticity. AssertRun observes an explicitly selected command and its declared artifacts. All three retain their own verification semantics and can run independently.

Workflow for a fresh dedicated workspace:

1. Verify the evaluation software against a separately trusted AssertDeploy contract.
2. Use AssertRun to record an explicitly authorized AssertReason command with a fresh output `report.json` relative to its workspace. Declare relevant existing input/config files if applicable. The report path must not exist before capture. Keep the AssertRun manifest outside the workload root.
3. Retain the AssertRun manifest pin independently at capture. Verify the AssertRun evidence and current declared artifacts using that pin.
4. Run AssertReason's own offline report verifier independently. Do not confuse a recorded exit code with an acceptable model score.
5. If needed, verify the preserved evidence directory using AssertDeploy, with trusted expected hashes of the report and manifest and an independently protected contract. Do not derive acceptance hashes from altered evidence after the fact.

No automatic integration, changes to the companion repositories, or claims of model execution authenticity. A client command's executable digest is not a digest of the running Ollama or llama.cpp server/model. Development qualification used AssertDeploy 0.1.0 and AssertReason 0.1.0rc1, including a synthetic loopback fixture and an operator-run local inference exercise. This validates integration mechanics only. Model metadata adapters and external trust anchors are not implemented.

Source references (reviewed at initiation):
- https://github.com/JohnCloudJr/assertdeploy/blob/main/README.md
- https://github.com/JohnCloudJr/assertreason/blob/main/README.md
- https://github.com/JohnCloudJr/assertreason/blob/main/docs/ASSERTDEPLOY.md
