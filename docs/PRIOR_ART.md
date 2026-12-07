# Preliminary competitive and naming assessment

- in-toto-run: direct prior art, recording command execution and before/after material/product digests, with signed link metadata. https://in-toto.io/docs/getting-started/ and https://in-toto.readthedocs.io/en/stable/command-line-tools/in-toto-run.html
- ReproZip: traces system calls and packages dependencies for reproduction, a considerably deeper approach. https://docs.reprozip.org/en/stable/index.html
- MLflow: tracks runs, metrics, parameters and artifacts. https://mlflow.org/docs/latest/ml/tracking/

Differentiation hypothesis: an intentionally small local Linux command-line recorder, standard-library runtime, explicit declared paths, no implicit raw argument/environment collection, pinned offline file verification, complementary to the existing Assert projects. Not a claim of novel provenance functionality or superiority. Interoperability with in-toto is a possible future direction. The current experimental manifest is NOT an in-toto attestation. Avoid proprietary cryptography.
