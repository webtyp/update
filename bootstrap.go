package update

import (
	"fmt"
	"strings"
)

// CosignVersion is the cosign release every bootstrap script downloads to verify a webtyp release;
// each binary is pinned by its SHA-256 in cosignSHA256 so scripts trust nothing unverified.
const CosignVersion = "v3.1.6"

const cosignReleaseURL = "https://github.com/sigstore/cosign/releases/download/"

var cosignSHA256 = map[Target]string{
	{GOOS: "linux", GOARCH: "amd64"}:   "318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6",
	{GOOS: "linux", GOARCH: "arm64"}:   "bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334",
	{GOOS: "darwin", GOARCH: "amd64"}:  "a91eebd5824c1d40a2f3fb730a65f470ec0acf99e5c63dc7b79c322eeb9b5549",
	{GOOS: "darwin", GOARCH: "arm64"}:  "0ce6045c42e9f21427b3a8b70d54b130ca35cdd88a38358cc303fc6fec7366ba",
	{GOOS: "windows", GOARCH: "amd64"}: "0a5abb35f16b18266d6f3991cb69f8933c4449c1eafb475ae57bde554b273ddf",
}

// CosignSHA256 returns the pinned SHA-256 hex digest of cosign CosignVersion for t, or "".
func CosignSHA256(t Target) string { return cosignSHA256[t] }

// BootstrapScript describes a signed binary downloaded and verified by a shell bootstrap script.
type BootstrapScript struct {
	Repo        string // GitHub "<owner>/<repo>" publishing the release
	Command     string // cmd/ binary name (AssetName(Command, target))
	InstallPath string // optional final install path (e.g. "/usr/local/bin/selfupdate"); "" runs from temp dir
	Header      string // optional comment header lines (each starting with "# ")
}

// InstallScriptSh returns a POSIX/bash bootstrap script that downloads the latest Release of b.Repo,
// verifies checksums.txt with pinned cosign against ReleaseOf(b.Repo), checks the binary SHA-256,
// optionally installs it to b.InstallPath (root-owned 0755), and executes it with "$@".
func InstallScriptSh(b BootstrapScript) string {
	signer := ReleaseOf(b.Repo)
	var pins strings.Builder
	for _, t := range ReleaseTargets {
		if t.GOOS == "windows" {
			continue
		}
		fmt.Fprintf(&pins, "  %s-%s) COSIGN_SHA=%s ;;\n", t.GOOS, t.GOARCH, cosignSHA256[t])
	}
	runLine := "\"$WORK/$BIN\" \"$@\"\n"
	if b.InstallPath != "" {
		runLine = fmt.Sprintf("install -o root -g root -m 0755 \"$WORK/$BIN\" %q\n%q \"$@\"\n", b.InstallPath, b.InstallPath)
	}
	return "#!/bin/bash\n" + b.Header + `set -euo pipefail

OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
case "$OS-$ARCH" in
` + pins.String() + `  *) echo "Unsupported platform: $OS-$ARCH" >&2; exit 1 ;;
esac

sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

LATEST=$(curl -fsSLI -o /dev/null -w '%{url_effective}' ` + githubURL + b.Repo + `/releases/latest)
TAG=${LATEST##*/}
BASE="` + githubURL + b.Repo + `/releases/download/$TAG"
BIN="` + b.Command + `-$OS-$ARCH"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "Downloading $BIN $TAG..."
curl -fsSL -o "$WORK/$BIN" "$BASE/$BIN"
curl -fsSL -o "$WORK/` + ChecksumsAsset + `" "$BASE/` + ChecksumsAsset + `"
curl -fsSL -o "$WORK/` + ChecksumsBundleAsset + `" "$BASE/` + ChecksumsBundleAsset + `"
curl -fsSL -o "$WORK/cosign" "` + cosignReleaseURL + CosignVersion + `/cosign-$OS-$ARCH"
[ "$(sha256 "$WORK/cosign")" = "$COSIGN_SHA" ] || { echo "cosign does not match its pinned sha256" >&2; exit 1; }
chmod +x "$WORK/cosign"

` + signer.CosignVerify(`"$WORK/cosign"`, `"$WORK/`+ChecksumsBundleAsset+`"`, `"$WORK/`+ChecksumsAsset+`"`, "$TAG") + `
WANT=$(awk -v f="$BIN" '$2 == f {print $1}' "$WORK/` + ChecksumsAsset + `")
[ -n "$WANT" ] && [ "$(sha256 "$WORK/$BIN")" = "$WANT" ] || { echo "$BIN does not match the signed checksums" >&2; exit 1; }

chmod +x "$WORK/$BIN"
` + runLine
}

// InstallScriptPs1 returns a PowerShell bootstrap script for Windows amd64 that verifies b.Repo's
// latest Release with pinned cosign before executing it.
func InstallScriptPs1(b BootstrapScript) string {
	signer := ReleaseOf(b.Repo)
	win := Target{GOOS: "windows", GOARCH: "amd64"}
	bin := AssetName(b.Command, win)
	return b.Header + `$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$tag = (Invoke-RestMethod -Uri "https://api.github.com/repos/` + b.Repo + `/releases/latest").tag_name
$base = "` + githubURL + b.Repo + `/releases/download/$tag"
$bin = "` + bin + `"
$work = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    Write-Host "Downloading $bin $tag..."
    $binPath = Join-Path $work $bin
    $sums = Join-Path $work "` + ChecksumsAsset + `"
    $bundle = Join-Path $work "` + ChecksumsBundleAsset + `"
    $cosign = Join-Path $work "cosign.exe"
    Invoke-WebRequest -Uri "$base/$bin" -OutFile $binPath
    Invoke-WebRequest -Uri "$base/` + ChecksumsAsset + `" -OutFile $sums
    Invoke-WebRequest -Uri "$base/` + ChecksumsBundleAsset + `" -OutFile $bundle
    Invoke-WebRequest -Uri "` + cosignReleaseURL + CosignVersion + `/` + AssetName("cosign", win) + `" -OutFile $cosign
    if ((Get-FileHash $cosign -Algorithm SHA256).Hash.ToLower() -ne "` + cosignSHA256[win] + `") { throw "cosign does not match its pinned sha256" }

    & ` + signer.CosignVerify("$cosign", "$bundle", "$sums", "$tag") + `
    if ($LASTEXITCODE -ne 0) { throw "the installer release is not signed by ` + b.Repo + `'s release workflow" }
    $want = Get-Content $sums | ForEach-Object { $f = $_ -split '\s+'; if ($f[1] -eq $bin) { $f[0] } }
    if (-not $want -or (Get-FileHash $binPath -Algorithm SHA256).Hash.ToLower() -ne $want) { throw "$bin does not match the signed checksums" }

    & $binPath @args
} finally {
    Remove-Item -Recurse -Force $work
}
`
}
