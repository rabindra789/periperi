Periperi 0.4.2 validates individual private key blocks, includes its own engine in workspace scans, and reports incomplete coverage in the sidebar, report and CBOM. Syft and Trivy run with offline settings. Trivy needs a local vulnerability database.

The release workflow packages one VSIX and tests it on Windows, Linux and macOS with CPython 3.12. Tests cover the synthetic detection corpus, verifier failure paths and the installed VS Code extension. The attached SHA256SUMS identifies the tested package.

Install CPython separately and set `ecdat.pythonPath` if needed.
