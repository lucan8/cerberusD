## QA details

- We used unit tests for checking connectivity between the daemon and the trust score engine, as well as the correct parsing of the data. These helped in spotting bugs such as endianness mismatches for data sent through the socket. These were used during the development part of the lifecycle.
- We implemented custom malware-like executables for end-to-end testing. These helped in tuning trust score engine parameters, as well as checking the validity of CLI commands. These were used during the testing part of the lifecycle.
- All unit tests are run during CI checks to ensure functional requirements are always met.
- Test coverage in C/C++ files is reduced, as implementation would have taken longer and time didn't allow for it.

## CI/CD details

To ensure code reliability and maintain high standards for our systems-level codebase,
we implemented a Continuous Integration (CI) pipeline using GitHub Actions.

Because our project relies on modern eBPF features and the latest toolchains,
standard CI environments were insufficient. We solved this by configuring our pipeline
to run inside an Arch Linux container. This provides us with rolling-release access
to the latest versions of clang, llvm, libbpf, and uv without complex manual compilation steps.

The pipeline triggers automatically on every Pull Request to the main branch and executes a strict quality gate:
- Environment Setup: Updates the system and installs necessary dependencies via pacman.
- Static Analysis: Enforces code style (make check-format) and runs linter checks (make tidy) to catch errors early.
- Compilation & Testing: Builds the binaries and executes the test suite to ensure functional integrity before any code is merged.