# Code Signing with SignPath Foundation

Tether's release workflow ([`.github/workflows/release.yml`](../.github/workflows/release.yml)) is pre-wired for free Windows code signing through the [SignPath Foundation](https://signpath.org/) using `signpath/github-action-submit-signing-request@v3`.

Because SignPath Foundation reviews and approves open-source projects manually, signing activates automatically once your project is approved and the repository secret/variables below are set. Until then, tagged releases still build and publish unsigned binaries with `SHA256SUMS.txt`.

## Prerequisites (already met in this repo)

- Public GitHub repository
- OSI-approved license ([`LICENSE`](../LICENSE), MIT)
- GitHub-hosted runner builds only (`windows-latest`, `ubuntu-latest`, `macos-latest`)
- Public GitHub Release containing the Windows binary (`tether-windows-x86_64.exe`)
- Clear documentation in [`README.md`](../README.md)

## One-time setup steps

1. Apply for a free open-source subscription at <https://signpath.org/apply>.
2. After approval, install the **SignPath GitHub App** on `ahmedfayaz-builds/Tether`.
3. In SignPath, create:
   - A **Project** (e.g. `tether`) linked to `https://github.com/ahmedfayaz-builds/Tether`
   - A **Trusted Build System** using `GitHub.com`
   - An **Artifact Configuration** matching `tether-windows-x86_64.exe` inside the uploaded ZIP artifact (`unsigned-windows-latest`)
   - A **Signing Policy** (e.g. `release-signing`) using the SignPath Foundation certificate
4. Create a CI **API token** in SignPath and add it to GitHub (`Settings > Secrets and variables > Actions`):
   - **Secret:** `SIGNPATH_API_TOKEN`
   - **Variable:** `SIGNPATH_ORGANIZATION_ID`
   - **Variable:** `SIGNPATH_PROJECT_SLUG` (e.g. `tether`)
   - **Variable:** `SIGNPATH_SIGNING_POLICY_SLUG` (e.g. `release-signing`)
5. Push a new `v*` tag (e.g. `git tag v0.1.1 && git push origin v0.1.1`) or re-run the `Release` workflow manually. The workflow will sign `tether-windows-x86_64.exe` via SignPath and attach the signed binary to the GitHub Release.
