package update

// GitHubActionsIssuer is the OIDC issuer of the GitHub Actions runner token named in a keyless signing certificate.
const GitHubActionsIssuer = "https://token.actions.githubusercontent.com"

// CosignInstallerAction is the GitHub Action that puts cosign on a runner, to sign a release (gorelease.BinaryRelease)
// or to verify one before running it (an action that downloads a webtyp binary).
const CosignInstallerAction = "sigstore/cosign-installer@v3"

const (
	githubURL    = "https://github.com/"
	workflowsDir = "/.github/workflows/"
	tagRef       = "@refs/tags/"
)

// Workflow names the GitHub Actions workflow allowed to sign a release: its repository and its file under
// .github/workflows. Every webtyp binary release is signed by ReleaseOf(<repository>).
// Example: update.Workflow{Repo: "acme/core", File: "release.yml"}
type Workflow struct {
	Repo string // "owner/name" of the repository the workflow runs in
	File string // file name under .github/workflows, e.g. "release.yml"
}

// ReleaseOf is the release workflow of repo (ReleaseWorkflowFile): the one workflow every webtyp binary release is
// built, signed and published by.
// Example: update.ReleaseOf("acme/core") == update.Workflow{Repo: "acme/core", File: "release.yml"}
func ReleaseOf(repo string) Workflow {
	return Workflow{Repo: repo, File: ReleaseWorkflowFile}
}

// Identity is the certificate subject GitHub gives the workflow when it runs for tag. tag may be a shell expression
// ("$TAG") when the result goes into a script.
// Example: update.ReleaseOf("acme/core").Identity("v1.2.0") == "https://github.com/acme/core/.github/workflows/release.yml@refs/tags/v1.2.0"
func (w Workflow) Identity(tag string) string {
	return githubURL + w.Repo + workflowsDir + w.File + tagRef + tag
}

// CosignVerify is the shell command that checks, with the cosign binary at cosign, that the Sigstore bundle at bundle
// signs the file at data and was issued to w for tag. Every argument may be a shell expression; the command exits
// non-zero when the check fails. It is the script form of keyless.Verify.
// Example: w.CosignVerify("cosign", `"$DIR/checksums.txt.sigstore.json"`, `"$DIR/checksums.txt"`, "$TAG")
func (w Workflow) CosignVerify(cosign, bundle, data, tag string) string {
	return cosign + " verify-blob --bundle " + bundle +
		` --certificate-identity "` + w.Identity(tag) + `"` +
		" --certificate-oidc-issuer " + GitHubActionsIssuer + " " + data
}
